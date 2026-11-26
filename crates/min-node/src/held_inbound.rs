// SPDX-License-Identifier: Apache-2.0
//! `A5-OPPORTUNISTIC-HOLD-LIMITS`: incoming messages held until the sender is bound
//! to the sender.
//!
//! Reception holds a message when there is nothing to verify the sender with: its
//! signature is checked via `lxmf_source_hash`, which is derived from the FULL
//! identity we do not have yet. A held message can be released only after
//! `PqBundleBound` — then the message is parsed again
//! (`A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG`).
//!
//! Previously this was a bare `HashMap<address, Vec<u8>>` in `node_loop`, and it had
//! three limits, none of which was named aloud:
//!
//! 1. **depth per sender = 1, and the excess was destroyed by overwriting.**
//!    `insert` silently overwrote the held message. The number here is not arbitrary:
//!    the sender's queue to us (`MAX_BLOCKED_SENDS_PER_PEER`) holds up to
//!    eight and releases them ALL AT ONCE at the moment it has bound us.
//!    Eight letters arriving in a row left us only one — the last, so a
//!    group invitation lost to a message that cannot be opened without it
//!    opened without it;
//! 2. **a ceiling of 64 senders with no expiry.** A stranger who took a slot
//!    and never showed a card kept it until the end of the process.
//!    Sixty-four of those — and reception stopped holding ANYTHING
//!    from new contacts, without a single entry in the log;
//! 3. **the refusal was silent.** The symmetric send queue counts the refusal and
//!    writes it down (`QUEUE-1`/`QUEUE-3`), reception does not: zero in the report meant
//!    "not visible", not "did not happen".
//!
//! All three limits are now named constants, the refusal and the expiry are
//! observable, and the order of held messages is preserved (a Welcome must be
//! parsed before the message it opens).

use std::collections::HashMap;
use std::time::Duration;

use min_identity::ADDRESS_LEN;
use tokio::time::Instant;

/// How many senders may simultaneously wait for their bundle. Each entry is
/// a decrypted LXMF (units of KB).
pub const MAX_HELD_SENDERS: usize = 64;

/// The depth of held messages PER SENDER.
///
/// The value is not chosen "with a margin" but taken from the other end of the same wire:
/// `MAX_BLOCKED_SENDS_PER_PEER` = 8 — the number the sender is entitled to hold
/// for us until it can encrypt to us, and it releases all eight at once.
/// Less here would mean destroying what it legitimately accumulated.
pub const MAX_HELD_PER_SENDER: usize = 8;

/// How long we wait for the sender's card before declaring the held message
/// lost.
///
/// We wait for the CARD specifically: while nothing is known about the peer, there is nothing
/// to fetch the bundle from (`PqReadiness::Unknown` — no address, no core key). The period
/// of our own cards by default is `DEFAULT_SELF_ANNOUNCE_INTERVAL_SECS`
/// = 240 s, so the expiry is taken as two such periods: one lost
/// card must not cost a message.
pub const HELD_INBOUND_TTL: Duration = Duration::from_secs(480);

/// The ceiling for ONE held message.
///
/// Counting the limit as a map of "senders × depth" would be a lie while only a
/// single packet is held: its body is already ≤ ~470 B
/// (`ORIGINATOR_WIRE_MAX`). But the same rule now also applies to
/// Resource-over-Link, where the body goes up to `MAX_EFFICIENT_SIZE` = 1 MB, and
/// "64 × 8" would turn into **512 MB** that anyone may occupy
/// without a single verified signature.
///
/// 8 KB is all that holding exists for (kp_req, Welcome, Commit,
/// the first app message of a group, the first 1-1 letter), with a margin; an attachment from
/// an unknown sender we did not sign up to buffer.
pub const MAX_HELD_WIRE: usize = 8 * 1024;

/// The ceiling of ALL held messages, on top of the per-item caps.
///
/// Without it `MAX_HELD_WIRE × MAX_HELD_SENDERS × MAX_HELD_PER_SENDER` = 4 MB,
/// and all four would be occupied by a stream of strangers. A megabyte is ~2000 first
/// contacts as single packets, i.e. with a multiple margin over
/// the scene for which the queue exists.
pub const MAX_HELD_BYTES: usize = 1024 * 1024;

/// `HELD-INBOUND-KEYED-ON-UNVERIFIED-SOURCE`: the share of the map available to
/// senders whose address we have **not seen in any card**.
///
/// # Why a share, not a common ceiling
///
/// The map's key is `lxmf.source_hash`, read from the wire whose signature
/// could not be verified (that is exactly why we hold it). So the key is chosen by the
/// **sender**, and the cost of forgery is zero: the measurement
/// (`tests/held_inbound_forged_source_flood.rs`) — **64 different map keys
/// from ONE attacker key**, in 64 packets, without a single recomputed
/// signature; it suffices to know our address, which is in every card. After this
/// the map is full for `HELD_INBOUND_TTL` = 480 s, and the node's log names the price itself:
/// "incoming NOT held — the message is LOST".
///
/// # What the share protects and what it does not — honestly
///
/// The discriminator is **whether we heard this address's card and whether the signature**
/// **of the letter matches its key** ([`sender_knowledge`]). "A path exists" alone is not enough
/// (TASK-196): addresses from our path table are visible to any neighbour, and a stream of letters
/// with such `source_hash` would occupy the share of known ones; eight forgeries per address X
/// would choose the queue depth of X. The LXMF signature is Ed25519 with the core key, and it is in
/// the card, so forging under a known address requires its private key,
/// and a letter with a mismatched signature is not held at all.
///
/// A sender whose address is entirely UNKNOWN to us is not protected by this share, and
/// cannot be protected: nothing distinguishes it from an anonymous one. The line is cured
/// to the extent that it can be — a stream of forged `source_hash` no longer
/// eats the slots of those whose card we heard.
pub const MAX_HELD_UNKNOWN_SENDERS: usize = 48;

/// The same share for the byte budget.
///
/// Slots alone are not enough: `hold` checks bytes FIRST, and on the Resource arm
/// (body up to [`MAX_HELD_WIRE`]) 128 messages choose the whole
/// [`MAX_HELD_BYTES`] before the 64 slots run out. So the two axes must be separated,
/// otherwise the second bypasses the first.
pub const MAX_HELD_UNKNOWN_BYTES: usize = MAX_HELD_BYTES / 4 * 3;

/// Whether we know the sender's address — that is, whether we heard its card.
///
/// A separate type, not a `bool`: the caller has other boolean flags next to it
/// ("hold", "verified"), and a swapped argument would not be caught by the compiler
/// (a guard bound to the wrong
/// half).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SenderKnowledge {
    /// A path to the address exists: we heard and verified this sender's card.
    /// It does not mean "verified" — we still lack the PQ bundle, which is why we hold.
    PathKnown,
    /// Nothing is known about the address. Exactly the case in which the map key
    /// is chosen by the sender.
    Unknown,
    /// TASK-196: the address key is known from the card, but the letter's signature with it does
    /// not match. This is a forgery, and it gets no slot whatsoever.
    Forged,
}

impl SenderKnowledge {
    /// The ceilings in force for this sender: `(senders, bytes)`.
    /// `None` — holding is not allowed at all.
    fn caps(self) -> Option<(usize, usize)> {
        match self {
            SenderKnowledge::PathKnown => Some((MAX_HELD_SENDERS, MAX_HELD_BYTES)),
            SenderKnowledge::Unknown => Some((MAX_HELD_UNKNOWN_SENDERS, MAX_HELD_UNKNOWN_BYTES)),
            SenderKnowledge::Forged => None,
        }
    }
}

/// TASK-196: what we know about the sender of the held letter `wire`.
///
/// A path to `source` exists: the letter's signature is checked against the card's core key:
/// matches — [`SenderKnowledge::PathKnown`], does not — [`SenderKnowledge::Forged`].
/// The address is thereby not bound to the key (only the PQ bundle does that), but
/// one can no longer choose a foreign known address with the map key for free.
pub fn sender_knowledge(
    table: &min_path::PathTable,
    source: &[u8; ADDRESS_LEN],
    wire: &[u8],
) -> SenderKnowledge {
    let Some(entry) = table.get(source) else {
        return SenderKnowledge::Unknown;
    };
    let claims_source = wire
        .get(min_lxmf::DESTINATION_LEN..min_lxmf::DESTINATION_LEN + ADDRESS_LEN)
        == Some(&source[..]);
    if claims_source && min_lxmf::verify_signature(wire, &entry.public_identity).is_ok() {
        SenderKnowledge::PathKnown
    } else {
        SenderKnowledge::Forged
    }
}

/// What happened to an attempt to hold. Distinguishing refusals is mandatory: "the queue
/// of this sender is full" and "the map of senders is full" are cured differently, and
/// one counter cannot tell them apart (`QUEUE-1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldOutcome {
    /// Held.
    Held,
    /// Refused: this sender already has [`MAX_HELD_PER_SENDER`] held.
    RefusedDepth,
    /// Refused: the map already holds [`MAX_HELD_SENDERS`] senders, and this one is
    /// new.
    RefusedSenders,
    /// Refused: one message exceeds [`MAX_HELD_WIRE`] — an attachment from
    /// an unverifiable sender.
    RefusedTooBig,
    /// Refused: the total held has already reached [`MAX_HELD_BYTES`].
    RefusedBytes,
    /// Refused: the signature does not match the key from the address's card
    /// ([`SenderKnowledge::Forged`]).
    RefusedForged,
}

#[derive(Debug)]
struct HeldQueue {
    wires: Vec<Vec<u8>>,
    /// The moment of the sender's FIRST held message. The expiry is counted
    /// from it, not from the last: otherwise a stream from one stranger would extend
    /// its slot to itself indefinitely.
    since: Instant,
}

/// The map of held incoming messages.
#[derive(Debug, Default)]
pub struct HeldInbound {
    by_sender: HashMap<[u8; ADDRESS_LEN], HeldQueue>,
}

impl HeldInbound {
    /// Hold `wire` from `sender`.
    ///
    /// On overflow we REFUSE, we do not evict — neither at the sender level
    /// nor at the map level. Eviction would change a message already taken into work
    /// into one not yet taken, and under a stream of strangers reception would degenerate into
    /// "only the last one arrives".
    pub fn hold(
        &mut self,
        sender: [u8; ADDRESS_LEN],
        wire: Vec<u8>,
        now: Instant,
        known: SenderKnowledge,
    ) -> HoldOutcome {
        // `HELD-INBOUND-KEYED-ON-UNVERIFIED-SOURCE`: the ceilings are not one-for-all.
        // The map key is chosen by the sender, so the one whose address
        // is unknown has access only to a SHARE of both axes.
        let Some((sender_cap, byte_cap)) = known.caps() else {
            return HoldOutcome::RefusedForged;
        };
        if wire.len() > MAX_HELD_WIRE {
            return HoldOutcome::RefusedTooBig;
        }
        if self.bytes() + wire.len() > byte_cap {
            return HoldOutcome::RefusedBytes;
        }
        match self.by_sender.get_mut(&sender) {
            Some(q) => {
                if q.wires.len() >= MAX_HELD_PER_SENDER {
                    return HoldOutcome::RefusedDepth;
                }
                q.wires.push(wire);
                HoldOutcome::Held
            }
            None => {
                if self.by_sender.len() >= sender_cap {
                    return HoldOutcome::RefusedSenders;
                }
                self.by_sender.insert(
                    sender,
                    HeldQueue {
                        wires: vec![wire],
                        since: now,
                    },
                );
                HoldOutcome::Held
            }
        }
    }

    /// `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: restore a sender's queue from the
    /// durable mirror on node startup.
    ///
    /// A separate entry point, not [`Self::hold`] in a loop, for two reasons, and both are
    /// silent:
    ///
    /// * `hold` dates the slot to the MOMENT OF THE CALL — restoring through it would
    ///   grant a queue that survived a restart a full expiry again, and
    ///   "survived a restart" would become indistinguishable from "lives forever if the node is
    ///   restarted more often than `HELD_INBOUND_TTL`";
    /// * a refusal by `hold` is an event about the INCOMING stream, and the caller counts
    ///   it in `note_held_inbound_refused`. A refusal on startup is not an incoming-stream
    ///   event: counted by the same counter, it would report "strangers flooded us" as
    ///   "the spool accumulated over past process lives".
    ///
    /// The same ceilings apply as at reception: the excess is DISCARDED, not
    /// evicting what was already accepted. Returns how many messages actually landed —
    /// and this number is not for a report: the caller uses it to trim the mirror to exactly the
    /// prefix that ended up in RAM.
    pub fn restore(
        &mut self,
        sender: [u8; ADDRESS_LEN],
        wires: Vec<Vec<u8>>,
        since: Instant,
    ) -> usize {
        if wires.is_empty() || self.by_sender.contains_key(&sender) {
            return 0;
        }
        if self.by_sender.len() >= MAX_HELD_SENDERS {
            return 0;
        }
        // On the first entry that does not fit we STOP, and do not jump over it.
        // A jump would leave a subset instead of a beginning, and the mirror would become
        // impossible to trim: `held_inbound_trim_sender` can "keep the first N by
        // `id`", but "keep these five out of eight" is something no `DELETE` can do
        // without being handed a list.
        //
        // The cost of stopping is NOT a deferral. The caller trims the mirror to exactly the
        // prefix that landed in RAM, so the tail is deleted FOREVER, not
        // waiting for the next startup. Let us lay out where this is right and where it is a
        // trade-off:
        //
        // * `kept.len() >= MAX_HELD_PER_SENDER` — a structural refusal that coincides
        //   with the ceiling on reception: beyond eight this sender would not have had
        //   the right to hold anyway. Deleting is right;
        // * `wire.len() > MAX_HELD_WIRE` — a permanent refusal: this entry will never
        //   come up, however many times the node is restarted. Deleting it is
        //   right; the small ones AFTER it are pure loss, accepted in order that
        //   the remainder stays a prefix;
        // * the `MAX_HELD_BYTES` budget is exhausted — a TRANSIENT refusal that depends on
        //   the load order: with fewer senders exactly these entries
        //   would fit. Here deletion loses what under another arrangement
        //   would have survived.
        //
        // The third sub-case is left as a named trade-off, not as a defect:
        // the cure (a second pass over the remainder, or a load order under which
        // the budget is spent predictably) costs more than the outcome itself, and
        // recording it unmeasured here would mean trading one silent
        // property for another.
        let mut budget = MAX_HELD_BYTES.saturating_sub(self.bytes());
        let mut kept: Vec<Vec<u8>> = Vec::new();
        for wire in wires {
            if kept.len() >= MAX_HELD_PER_SENDER || wire.len() > MAX_HELD_WIRE {
                break;
            }
            let Some(left) = budget.checked_sub(wire.len()) else {
                break;
            };
            budget = left;
            kept.push(wire);
        }
        if kept.is_empty() {
            return 0;
        }
        let n = kept.len();
        self.by_sender
            .insert(sender, HeldQueue { wires: kept, since });
        n
    }

    /// TASK-552: how many items of `sender` are held.
    pub fn count_for(&self, sender: &[u8; ADDRESS_LEN]) -> usize {
        self.by_sender.get(sender).map_or(0, |q| q.wires.len())
    }

    /// Take everything held from `sender` in arrival order.
    pub fn take(&mut self, sender: &[u8; ADDRESS_LEN]) -> Vec<Vec<u8>> {
        self.by_sender
            .remove(sender)
            .map(|q| q.wires)
            .unwrap_or_default()
    }

    /// The senders whose messages await binding. The engine needs them: while nothing
    /// was known about the peer, there was nothing to start the fetch from, and someone other than
    /// the reception itself must retry.
    pub fn senders(&self) -> Vec<[u8; ADDRESS_LEN]> {
        self.by_sender.keys().copied().collect()
    }

    /// When `sender`'s first held message came: how long its bundle has
    /// been waited for (TASK-170 (e), the stall that sends the wait on to
    /// the storage node).
    pub fn since(&self, sender: &[u8; ADDRESS_LEN]) -> Option<Instant> {
        self.by_sender.get(sender).map(|q| q.since)
    }

    /// Discard the held messages whose expiry has passed. Returns
    /// `(sender, how many messages were discarded)` — a counter of MESSAGES, not
    /// senders: "one slot expired" and "one slot with eight letters expired"
    /// would otherwise be indistinguishable.
    pub fn expire(&mut self, now: Instant, ttl: Duration) -> Vec<([u8; ADDRESS_LEN], usize)> {
        let dead: Vec<[u8; ADDRESS_LEN]> = self
            .by_sender
            .iter()
            .filter(|(_, q)| now.saturating_duration_since(q.since) >= ttl)
            .map(|(k, _)| *k)
            .collect();
        dead.into_iter()
            .filter_map(|k| self.by_sender.remove(&k).map(|q| (k, q.wires.len())))
            .collect()
    }

    /// How many senders are now in the map.
    pub fn len(&self) -> usize {
        self.by_sender.len()
    }

    /// How many bytes are held in total. Computed by a walk, not as a field-
    /// accumulator: the map is small by construction (≤ 64 × 8), and a diverging
    /// counter is the same class of error this whole unit is written to catch;
    /// so the sum is recomputed.
    pub fn bytes(&self) -> usize {
        self.by_sender
            .values()
            .flat_map(|q| q.wires.iter())
            .map(Vec::len)
            .sum()
    }

    /// `true` when no sender has a held message.
    pub fn is_empty(&self) -> bool {
        self.by_sender.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(n: u8) -> [u8; ADDRESS_LEN] {
        [n; ADDRESS_LEN]
    }

    /// Before this slice a second letter from the same stranger OVERWROTE the first
    /// (`insert` by one key), and the order was the reverse of the intent: an invitation
    /// to a group lost to a message which cannot be opened without it.
    #[test]
    fn a_second_message_no_longer_erases_the_first() {
        let mut held = HeldInbound::default();
        let t0 = Instant::now();
        assert_eq!(
            held.hold(addr(1), b"welcome".to_vec(), t0, SenderKnowledge::Unknown),
            HoldOutcome::Held
        );
        assert_eq!(
            held.hold(addr(1), b"app-msg".to_vec(), t0, SenderKnowledge::Unknown),
            HoldOutcome::Held
        );
        assert_eq!(
            held.take(&addr(1)),
            vec![b"welcome".to_vec(), b"app-msg".to_vec()],
            "arrival order must be preserved: Welcome is parsed first"
        );
        assert!(held.is_empty(), "taken items do not remain in the map");
    }

    /// Startup respects the depth ceiling and returns the NUMBER that landed: the caller
    /// trims the mirror by it. The return value is checked together with the contents —
    /// `restore`, which took in eight and reported "twelve", would leave in the
    /// mirror four entries that are not in RAM.
    #[test]
    fn restore_keeps_a_prefix_and_reports_its_length() {
        let mut held = HeldInbound::default();
        let wires: Vec<Vec<u8>> = (0..MAX_HELD_PER_SENDER + 4)
            .map(|i| vec![i as u8; 4])
            .collect();
        let got = held.restore(addr(1), wires, Instant::now());
        assert_eq!(got, MAX_HELD_PER_SENDER);
        let taken = held.take(&addr(1));
        assert_eq!(taken.len(), got, "one thing was said, another was expected");
        assert_eq!(
            taken[0],
            vec![0u8; 4],
            "the HEAD of the queue must survive: the mirror can only be truncated by the first \
                `id`s, and nothing can describe a subset instead of a prefix"
        );
    }

    /// An entry that does not fit the byte budget ABORTS the queue rather than being skipped:
    /// otherwise what was kept would be a subset. The control — the first entry,
    /// which must fit.
    #[test]
    fn restore_stops_at_the_first_wire_that_does_not_fit() {
        let mut held = HeldInbound::default();
        let big = vec![0u8; MAX_HELD_WIRE + 1];
        let got = held.restore(
            addr(1),
            vec![b"small".to_vec(), big, b"tail".to_vec()],
            Instant::now(),
        );
        assert_eq!(got, 1, "after a bad record the tail must not be taken");
        assert_eq!(held.take(&addr(1)), vec![b"small".to_vec()]);
    }

    /// The age of the restored queue is ITS OWN, not the moment of startup. Otherwise
    /// "survived a restart" would be indistinguishable from "lives forever if the node is
    /// restarted more often than its expiry".
    #[test]
    fn restore_does_not_reset_the_expiry_clock() {
        let mut held = HeldInbound::default();
        let now = Instant::now();
        let since = now.checked_sub(HELD_INBOUND_TTL).unwrap();
        assert_eq!(held.restore(addr(1), vec![b"old".to_vec()], since), 1);
        let expired = held.expire(now, HELD_INBOUND_TTL);
        assert_eq!(
            expired,
            vec![(addr(1), 1)],
            "the restored queue outlived its term — the mark was not carried over"
        );
    }

    /// A sender's burst is exactly `MAX_BLOCKED_SENDS_PER_PEER`, so ALL eight must fit,
    /// and the ninth is a deliberate refusal, not an overwrite.
    #[test]
    fn the_whole_senders_burst_fits_and_the_ninth_is_refused() {
        let mut held = HeldInbound::default();
        let t0 = Instant::now();
        for i in 0..MAX_HELD_PER_SENDER {
            assert_eq!(
                held.hold(addr(1), vec![i as u8], t0, SenderKnowledge::Unknown),
                HoldOutcome::Held,
                "a sender's burst must fit entirely"
            );
        }
        assert_eq!(
            held.hold(addr(1), vec![99], t0, SenderKnowledge::Unknown),
            HoldOutcome::RefusedDepth
        );
        let taken = held.take(&addr(1));
        assert_eq!(taken.len(), MAX_HELD_PER_SENDER);
        assert_eq!(
            taken[0],
            vec![0],
            "the refusal did not touch what was already held"
        );
    }

    /// A control arm for the senders' ceiling: it must refuse a NEW one,
    /// but not the one already in the map — otherwise "the map is full" would read as
    /// "reception died entirely".
    ///
    /// The `PathKnown` arm is the ceiling of the WHOLE map; the share of unknowns
    /// is checked by `tests/held_inbound_forged_source_flood.rs`.
    #[test]
    fn the_sender_cap_refuses_a_newcomer_but_not_a_held_one() {
        let mut held = HeldInbound::default();
        let t0 = Instant::now();
        for i in 0..MAX_HELD_SENDERS {
            assert_eq!(
                held.hold(addr(i as u8), vec![0], t0, SenderKnowledge::PathKnown),
                HoldOutcome::Held
            );
        }
        assert_eq!(
            held.hold(addr(200), vec![0], t0, SenderKnowledge::PathKnown),
            HoldOutcome::RefusedSenders
        );
        assert_eq!(
            held.hold(addr(0), vec![1], t0, SenderKnowledge::PathKnown),
            HoldOutcome::Held,
            "an already held sender must not hit the MAP ceiling"
        );
        assert_eq!(held.len(), MAX_HELD_SENDERS);
    }

    /// That very dead end: a stranger who never showed a card held a
    /// slot until the end of the process. It is enough to occupy the share of strangers, and
    /// stopped holding anything from new contacts FOREVER.
    ///
    /// The arm measures exactly the share of unknowns: the share is what fills up the stream
    /// with a forged `source_hash`, and the expiry is the only thing that
    /// releases it.
    #[test]
    fn a_sender_who_never_shows_up_stops_holding_the_slot() {
        let mut held = HeldInbound::default();
        let t0 = Instant::now();
        for i in 0..MAX_HELD_UNKNOWN_SENDERS {
            held.hold(addr(i as u8), vec![0], t0, SenderKnowledge::Unknown);
        }
        assert_eq!(
            held.hold(addr(200), vec![0], t0, SenderKnowledge::Unknown),
            HoldOutcome::RefusedSenders,
            "control: before expiry the share of strangers is indeed full"
        );

        let expired = held.expire(t0 + HELD_INBOUND_TTL, HELD_INBOUND_TTL);
        assert_eq!(expired.len(), MAX_HELD_UNKNOWN_SENDERS);
        assert!(held.is_empty());
        assert_eq!(
            held.hold(
                addr(200),
                vec![0],
                t0 + HELD_INBOUND_TTL,
                SenderKnowledge::Unknown
            ),
            HoldOutcome::Held,
            "after expiry intake must hold again"
        );
    }

    /// The expiry is counted from the FIRST held message: otherwise a stream from one
    /// stranger would extend its slot to itself indefinitely.
    #[test]
    fn the_deadline_is_measured_from_the_first_message_not_the_last() {
        let mut held = HeldInbound::default();
        let t0 = Instant::now();
        held.hold(addr(1), vec![0], t0, SenderKnowledge::Unknown);
        let late = t0 + HELD_INBOUND_TTL - Duration::from_secs(1);
        held.hold(addr(1), vec![1], late, SenderKnowledge::Unknown);
        assert!(
            held.expire(late, HELD_INBOUND_TTL).is_empty(),
            "control: before expiry nothing is evicted"
        );
        let expired = held.expire(t0 + HELD_INBOUND_TTL, HELD_INBOUND_TTL);
        assert_eq!(
            expired,
            vec![(addr(1), 2)],
            "evicted items are counted as MESSAGES, not senders"
        );
    }

    /// The rule of holding now also applies to Resource-over-Link, where the body
    /// is up to a megabyte. Without a per-item ceiling, "64 senders × 8" would mean
    /// **512 MB** that anyone may occupy without a single verified
    /// signature.
    #[test]
    fn an_attachment_sized_body_from_a_stranger_is_not_buffered() {
        let mut held = HeldInbound::default();
        let t0 = Instant::now();
        assert_eq!(
            held.hold(
                addr(1),
                vec![0u8; MAX_HELD_WIRE + 1],
                t0,
                SenderKnowledge::Unknown
            ),
            HoldOutcome::RefusedTooBig
        );
        assert!(held.is_empty());
        // A control: exactly the ceiling — it fits. Otherwise the test would measure "we hold
        // nothing", not "we do not hold attachments".
        assert_eq!(
            held.hold(
                addr(1),
                vec![0u8; MAX_HELD_WIRE],
                t0,
                SenderKnowledge::Unknown
            ),
            HoldOutcome::Held
        );
        assert_eq!(held.bytes(), MAX_HELD_WIRE);
    }

    /// The per-item ceiling is not enough: `MAX_HELD_WIRE × 64 × 8` = 4 MB of claim against
    /// a megabyte of budget.
    ///
    /// The `PathKnown` arm is the budget of the WHOLE map; the share of unknowns (3/4)
    /// is checked by `tests/held_inbound_forged_source_flood.rs`.
    #[test]
    fn the_whole_map_has_a_byte_budget_too() {
        let mut held = HeldInbound::default();
        let t0 = Instant::now();
        let mut n = 0usize;
        for i in 0..MAX_HELD_SENDERS {
            for _ in 0..MAX_HELD_PER_SENDER {
                if held.hold(
                    addr(i as u8),
                    vec![0u8; MAX_HELD_WIRE],
                    t0,
                    SenderKnowledge::PathKnown,
                ) == HoldOutcome::Held
                {
                    n += 1;
                }
            }
        }
        assert!(held.bytes() <= MAX_HELD_BYTES, "the budget must hold");
        assert_eq!(
            n,
            MAX_HELD_BYTES / MAX_HELD_WIRE,
            "must fit exactly as much as the budget allows"
        );
        assert_eq!(
            held.hold(
                addr(0),
                vec![0u8; MAX_HELD_WIRE],
                t0,
                SenderKnowledge::PathKnown
            ),
            HoldOutcome::RefusedBytes
        );
    }

    /// The engine needs the list of those for whom there was not yet anything to start
    /// the fetch from.
    #[test]
    fn senders_lists_everyone_waiting() {
        let mut held = HeldInbound::default();
        let t0 = Instant::now();
        held.hold(addr(1), vec![0], t0, SenderKnowledge::Unknown);
        held.hold(addr(2), vec![0], t0, SenderKnowledge::Unknown);
        let mut got = held.senders();
        got.sort();
        assert_eq!(got, vec![addr(1), addr(2)]);
    }
}
