// SPDX-License-Identifier: Apache-2.0
use super::*;
use min_crypto::pair_envelope::{pair_alive, PAIR_ACK_LEN};

const NOW: u64 = 1_800_000_000;
const DAY: u64 = 24 * 60 * 60;
/// Past [`PAIR_EVICT_IDLE_SECS`] for every pair filled at `NOW`.
const LATER: u64 = NOW + 2 * DAY;

fn seed(n: u32) -> Seed {
    let mut s = [0u8; PAIR_SEED_LEN];
    s[..4].copy_from_slice(&n.to_be_bytes());
    s[4] = 0xA5;
    Zeroizing::new(s)
}

fn addr(n: u32) -> Address {
    let mut a = [0x11u8; ADDRESS_LEN];
    a[..4].copy_from_slice(&n.to_be_bytes());
    a
}

const STRANGER: SenderTrust = SenderTrust::Stranger;
const CO: SenderTrust = SenderTrust::CoMember;
const CONTACT: SenderTrust = SenderTrust::Contact;

fn inbound(sender: u32, n: u32, established_at: u64, trust: SenderTrust) -> InboundPair {
    InboundPair {
        sender: addr(sender),
        seed: seed(n),
        established_at,
        expires_at: established_at + 21 * DAY,
        trust,
        last_used: established_at,
    }
}

fn outbound(n: u32, established_at: u64) -> OutboundPair {
    OutboundPair {
        seed: seed(n),
        established_at,
        expires_at: established_at + 21 * DAY,
        confirmed: false,
    }
}

#[test]
fn an_ack_from_any_sender_confirms_the_pair_it_names() {
    let mut reg = PairRegistry::default();
    reg.start_outbound(addr(1), outbound(1, NOW));
    reg.start_outbound(addr(2), outbound(2, NOW));
    reg.take_dirty();
    assert_eq!(reg.confirm_ack(&pair_ack(&seed(2))), Some(addr(2)));
    assert!(reg.take_dirty());
    assert!(reg.outbound_confirmed(&addr(2), NOW).is_some());
    assert!(reg.outbound_confirmed(&addr(1), NOW).is_none());
    // A forged tag under a known pair id, a short ack, an unknown pair.
    let mut forged = pair_ack(&seed(1));
    forged[PAIR_ACK_LEN - 1] ^= 1;
    assert_eq!(reg.confirm_ack(&forged), None);
    assert_eq!(
        reg.confirm_ack(&pair_ack(&seed(1))[..PAIR_ACK_LEN - 1]),
        None
    );
    assert_eq!(reg.confirm_ack(&pair_ack(&seed(3))), None);
    assert!(reg.outbound_confirmed(&addr(1), NOW).is_none());
    assert!(!reg.take_dirty());
}

/// TASK-236: a receipt names the peer and the SPK it opened on, among
/// the candidates the caller gives; it confirms nothing.
#[test]
fn a_receipt_names_its_peer_and_spk_and_confirms_nothing() {
    const SPK: [u8; 32] = [0x51; 32];
    const OTHER_SPK: [u8; 32] = [0x52; 32];
    let mut reg = PairRegistry::default();
    reg.start_outbound(addr(1), outbound(1, NOW));
    reg.start_outbound(addr(2), outbound(2, NOW));
    reg.take_dirty();
    let spks = |peer: &Address| {
        if *peer == addr(2) {
            vec![OTHER_SPK, SPK]
        } else {
            Vec::new()
        }
    };
    let receipt = pair_alive(&seed(2), &SPK);
    assert_eq!(reg.alive_spk(&receipt, spks), Some((addr(2), SPK)));
    assert!(reg.outbound_confirmed(&addr(2), NOW).is_none());
    assert!(!reg.take_dirty());
    assert_eq!(
        reg.alive_spk(&pair_alive(&seed(2), &[0x53; 32]), spks),
        None
    );
    assert_eq!(reg.alive_spk(&pair_alive(&seed(1), &SPK), spks), None);
    assert_eq!(reg.alive_spk(&pair_ack(&seed(2)), spks), None);
    assert_eq!(reg.alive_spk(&receipt[..PAIR_ACK_LEN - 1], spks), None);
}

#[test]
fn inbound_is_stored_found_by_id_and_touched() {
    let mut reg = PairRegistry::default();
    assert_eq!(
        reg.accept_inbound(inbound(1, 1, NOW, CO), NOW),
        InboundOutcome::Stored
    );
    let id = pair_id(&seed(1));
    assert_eq!(*reg.inbound_seed(&id, NOW + 50).unwrap(), *seed(1));
    assert_eq!(reg.inbound(&id).unwrap().last_used, NOW + 50);
    assert!(reg.inbound_seed(&pair_id(&seed(2)), NOW).is_none());
}

#[test]
fn a_repeated_transfer_changes_nothing_and_a_collision_is_refused() {
    let mut reg = PairRegistry::default();
    reg.accept_inbound(inbound(1, 1, NOW, CO), NOW);
    let mut again = inbound(1, 1, NOW + 100, CO);
    again.expires_at = NOW + 99 * DAY;
    assert_eq!(reg.accept_inbound(again, NOW), InboundOutcome::AlreadyKnown);
    let id = pair_id(&seed(1));
    assert_eq!(
        reg.inbound(&id).unwrap().expires_at,
        NOW + 21 * DAY,
        "not extended"
    );
    assert_eq!(reg.inbound(&id).unwrap().established_at, NOW);

    // Same id, other seed: a 64-bit id collision cannot be found by
    // search here, so plant another seed under the id directly.
    reg.inbound.insert(id, inbound(3, 3, NOW, CO));
    assert_eq!(
        reg.accept_inbound(inbound(1, 1, NOW, CO), NOW),
        InboundOutcome::Collision
    );
    assert_eq!(
        *reg.inbound(&id).unwrap().seed,
        *seed(3),
        "planted seed kept"
    );
}

#[test]
fn a_sender_keeps_its_two_newest_pairs() {
    let mut reg = PairRegistry::default();
    reg.accept_inbound(inbound(1, 1, NOW, CO), NOW);
    reg.accept_inbound(inbound(1, 2, NOW + 10, CO), NOW);
    assert_eq!(
        reg.accept_inbound(inbound(1, 3, NOW - 5, CO), NOW),
        InboundOutcome::Older
    );
    assert_eq!(
        reg.accept_inbound(inbound(1, 4, NOW + 20, CO), NOW),
        InboundOutcome::Stored
    );
    assert_eq!(reg.inbound_len(), 2);
    assert!(reg.inbound(&pair_id(&seed(1))).is_none(), "oldest replaced");
    assert!(reg.inbound(&pair_id(&seed(2))).is_some());
    assert!(reg.inbound(&pair_id(&seed(4))).is_some());
}

#[test]
fn strangers_are_refused_over_their_share_and_never_evict() {
    let mut reg = PairRegistry::default();
    // Sender 0 holds two pairs, senders 1.. one each: the share is full.
    assert_eq!(
        reg.accept_inbound(inbound(0, 90_000, NOW, STRANGER), NOW),
        InboundOutcome::Stored
    );
    for n in 0..INBOUND_PAIR_STRANGER_MAX as u32 - 1 {
        assert_eq!(
            reg.accept_inbound(inbound(n, n, NOW + 1, STRANGER), NOW),
            InboundOutcome::Stored
        );
    }
    let next = INBOUND_PAIR_STRANGER_MAX as u32;
    assert_eq!(
        reg.accept_inbound(inbound(next, next, NOW, STRANGER), NOW),
        InboundOutcome::Full
    );
    // A stranger's second pair grows the share as well.
    assert_eq!(
        reg.accept_inbound(inbound(1, 90_001, NOW + 2, STRANGER), NOW),
        InboundOutcome::Full
    );
    // A known sender still gets in.
    assert_eq!(
        reg.accept_inbound(inbound(next + 1, next + 1, NOW, CO), NOW),
        InboundOutcome::Stored
    );
    // A stranger replacing its own oldest pair does not grow the share.
    assert_eq!(
        reg.accept_inbound(inbound(0, 90_002, NOW + 2, STRANGER), NOW),
        InboundOutcome::Stored
    );
    assert!(
        reg.inbound(&pair_id(&seed(90_000))).is_none(),
        "oldest replaced"
    );
    assert_eq!(reg.inbound_len(), INBOUND_PAIR_STRANGER_MAX + 1);
}

/// Fill the registry to the total: the stranger share, then `contacts`
/// contacts, then co-members; sender `n` holds seed `n`.
fn fill(reg: &mut PairRegistry, contacts: u32) {
    let strangers = INBOUND_PAIR_STRANGER_MAX as u32;
    for n in 0..INBOUND_PAIR_MAX as u32 {
        let trust = if n < strangers {
            STRANGER
        } else if n < strangers + contacts {
            CONTACT
        } else {
            CO
        };
        assert_eq!(
            reg.accept_inbound(inbound(n, n, NOW, trust), NOW),
            InboundOutcome::Stored
        );
    }
}

fn count(reg: &PairRegistry, trust: SenderTrust) -> usize {
    reg.inbound
        .values()
        .filter(|held| held.trust == trust)
        .count()
}

/// Mark every co-member pair used after the contacts' pairs, so a
/// trust-blind LRU would pick a contact.
fn touch_co_members(reg: &mut PairRegistry) {
    for held in reg.inbound.values_mut() {
        if held.trust == CO {
            held.last_used = NOW + 100;
        }
    }
}

#[test]
fn a_co_member_never_evicts_a_contact_even_the_least_recently_used() {
    let mut reg = PairRegistry::default();
    fill(&mut reg, 100);
    touch_co_members(&mut reg);
    let full = INBOUND_PAIR_MAX as u32;
    assert!(matches!(
        reg.accept_inbound(inbound(full, full, NOW, CO), LATER),
        InboundOutcome::StoredEvicting { .. }
    ));
    assert_eq!(count(&reg, CONTACT), 100);
    assert_eq!(reg.inbound_len(), INBOUND_PAIR_MAX);
}

#[test]
fn a_co_member_is_refused_when_only_contacts_could_be_evicted() {
    let mut reg = PairRegistry::default();
    fill(
        &mut reg,
        (INBOUND_PAIR_MAX - INBOUND_PAIR_STRANGER_MAX) as u32,
    );
    let full = INBOUND_PAIR_MAX as u32;
    assert_eq!(
        reg.accept_inbound(inbound(full, full, NOW, CO), NOW),
        InboundOutcome::Full
    );
    // A contact evicts a contact when no co-member pair is left.
    assert!(matches!(
        reg.accept_inbound(inbound(full + 1, full + 1, NOW, CONTACT), NOW),
        InboundOutcome::StoredEvicting {
            trust: SenderTrust::Contact,
            ..
        }
    ));
    assert_eq!(reg.inbound_len(), INBOUND_PAIR_MAX);
}

#[test]
fn a_contact_evicts_a_co_member_before_a_contact() {
    let mut reg = PairRegistry::default();
    fill(&mut reg, 100);
    touch_co_members(&mut reg);
    let co_members = count(&reg, CO);
    let full = INBOUND_PAIR_MAX as u32;
    assert!(matches!(
        reg.accept_inbound(inbound(full, full, NOW, CONTACT), NOW),
        InboundOutcome::StoredEvicting {
            trust: SenderTrust::CoMember,
            ..
        }
    ));
    assert_eq!(count(&reg, CONTACT), 101);
    assert_eq!(count(&reg, CO), co_members - 1);
}

#[test]
fn co_member_evictions_are_capped_per_window_and_contact_ones_are_not() {
    let mut reg = PairRegistry::default();
    fill(&mut reg, 0);
    let first = INBOUND_PAIR_MAX as u32;
    for n in first..first + PAIR_EVICT_PER_WINDOW as u32 {
        assert!(matches!(
            reg.accept_inbound(inbound(n, n, NOW, CO), LATER + 1),
            InboundOutcome::StoredEvicting { .. }
        ));
    }
    let next = first + PAIR_EVICT_PER_WINDOW as u32;
    assert_eq!(
        reg.accept_inbound(inbound(next, next, NOW, CO), LATER + 2),
        InboundOutcome::Full,
        "budget spent"
    );
    assert!(matches!(
        reg.accept_inbound(inbound(next + 1, next + 1, NOW, CONTACT), LATER + 2),
        InboundOutcome::StoredEvicting { .. }
    ));
    assert!(matches!(
        reg.accept_inbound(
            inbound(next + 2, next + 2, NOW, CO),
            LATER + 1 + PAIR_EVICT_WINDOW_SECS
        ),
        InboundOutcome::StoredEvicting { .. }
    ));
}

#[test]
fn a_co_member_evicts_only_a_pair_idle_past_the_threshold_and_a_contact_any() {
    let mut reg = PairRegistry::default();
    fill(&mut reg, 0);
    let full = INBOUND_PAIR_MAX as u32;
    let active = NOW + PAIR_EVICT_IDLE_SECS - 1;
    assert_eq!(
        reg.accept_inbound(inbound(full, full, active, CO), active),
        InboundOutcome::Full,
        "every co-member pair is active"
    );
    assert!(matches!(
        reg.accept_inbound(inbound(full + 1, full + 1, active, CONTACT), active),
        InboundOutcome::StoredEvicting { .. }
    ));
    let idle = NOW + PAIR_EVICT_IDLE_SECS;
    assert!(matches!(
        reg.accept_inbound(inbound(full + 2, full + 2, idle, CO), idle),
        InboundOutcome::StoredEvicting { .. }
    ));
    assert_eq!(reg.inbound_len(), INBOUND_PAIR_MAX);
}

#[test]
fn reclassify_sets_the_trust_of_every_pair_of_the_sender() {
    let mut reg = PairRegistry::default();
    reg.accept_inbound(inbound(1, 1, NOW, STRANGER), NOW);
    reg.accept_inbound(inbound(1, 2, NOW + 1, STRANGER), NOW);
    reg.accept_inbound(inbound(2, 3, NOW, STRANGER), NOW);
    reg.reclassify(&addr(1), CONTACT);
    assert_eq!(reg.inbound(&pair_id(&seed(1))).unwrap().trust, CONTACT);
    assert_eq!(reg.inbound(&pair_id(&seed(2))).unwrap().trust, CONTACT);
    assert_eq!(reg.inbound(&pair_id(&seed(3))).unwrap().trust, STRANGER);
}

#[test]
fn the_acks_of_a_sender_are_those_of_its_live_pairs_only() {
    let mut reg = PairRegistry::default();
    assert!(reg.inbound_acks_of(&addr(1), NOW).is_empty());
    reg.accept_inbound(inbound(1, 1, NOW - 22 * DAY, CONTACT), NOW);
    reg.accept_inbound(inbound(1, 2, NOW, CONTACT), NOW);
    reg.accept_inbound(inbound(2, 3, NOW, CONTACT), NOW);
    assert_eq!(
        reg.inbound_acks_of(&addr(1), NOW),
        vec![pair_ack(&seed(2))],
        "an expired pair and another sender's pair are not acked"
    );
    reg.accept_inbound(inbound(1, 4, NOW + 1, CONTACT), NOW);
    let mut acks = reg.inbound_acks_of(&addr(1), NOW);
    acks.sort();
    let mut want = vec![pair_ack(&seed(2)), pair_ack(&seed(4))];
    want.sort();
    assert_eq!(acks, want);
}

#[test]
fn a_sender_is_as_trusted_as_its_newest_pair() {
    let mut reg = PairRegistry::default();
    assert_eq!(reg.sender_trust(&addr(1)), None);
    reg.accept_inbound(inbound(1, 1, NOW, STRANGER), NOW);
    assert_eq!(reg.sender_trust(&addr(1)), Some(STRANGER));
    reg.accept_inbound(inbound(1, 2, NOW + 1, CONTACT), NOW);
    reg.accept_inbound(inbound(2, 3, NOW + 2, CO), NOW);
    assert_eq!(reg.sender_trust(&addr(1)), Some(CONTACT));
    assert_eq!(reg.sender_trust(&addr(2)), Some(CO));
}

#[test]
fn a_co_member_over_the_total_evicts_the_least_recently_used_co_member_pair() {
    let mut reg = PairRegistry::default();
    let strangers = INBOUND_PAIR_STRANGER_MAX as u32;
    for n in 0..strangers {
        reg.accept_inbound(inbound(n, n, NOW, STRANGER), NOW);
    }
    for n in strangers..INBOUND_PAIR_MAX as u32 {
        reg.accept_inbound(inbound(n, n, NOW, CO), NOW);
    }
    assert_eq!(reg.inbound_len(), INBOUND_PAIR_MAX);
    // Every known pair used later than the one of sender `strangers + 7`.
    for n in strangers..INBOUND_PAIR_MAX as u32 {
        if n != strangers + 7 {
            reg.inbound_seed(&pair_id(&seed(n)), NOW + 100);
        }
    }
    let full = INBOUND_PAIR_MAX as u32;
    assert_eq!(
        reg.accept_inbound(inbound(full, full, NOW, CO), LATER),
        InboundOutcome::StoredEvicting {
            evicted: pair_id(&seed(strangers + 7)),
            trust: SenderTrust::CoMember,
        }
    );
    assert_eq!(reg.inbound_len(), INBOUND_PAIR_MAX);
    // A stranger does not evict even with the total full.
    assert_eq!(
        reg.accept_inbound(inbound(full + 1, full + 1, NOW, STRANGER), NOW),
        InboundOutcome::Full
    );
}

#[test]
fn outbound_pending_then_confirmed_by_its_ack_erases_older_pairs() {
    let mut reg = PairRegistry::default();
    let peer = addr(9);
    reg.start_outbound(peer, outbound(1, NOW));
    reg.confirm_outbound(&peer, &pair_ack(&seed(1)));
    reg.start_outbound(peer, outbound(2, NOW + 10));
    assert_eq!(
        *reg.outbound_confirmed(&peer, NOW + 20).unwrap().seed,
        *seed(1)
    );
    assert_eq!(
        *reg.outbound_pending(&peer, NOW + 20).unwrap().seed,
        *seed(2)
    );

    assert!(
        !reg.confirm_outbound(&peer, &pair_ack(&seed(3))),
        "foreign ack"
    );
    assert!(
        !reg.confirm_outbound(&addr(8), &pair_ack(&seed(2))),
        "other peer"
    );
    assert!(reg.confirm_outbound(&peer, &pair_ack(&seed(2))));
    assert_eq!(
        *reg.outbound_confirmed(&peer, NOW + 20).unwrap().seed,
        *seed(2)
    );
    assert!(reg.outbound_pending(&peer, NOW + 20).is_none());
    assert_eq!(reg.outbound[&peer].len(), 1, "older seed erased");
}

#[test]
fn outbound_is_not_used_within_the_expiry_margin() {
    let mut reg = PairRegistry::default();
    let peer = addr(9);
    reg.start_outbound(peer, outbound(1, NOW));
    reg.confirm_outbound(&peer, &pair_ack(&seed(1)));
    let expires = NOW + 21 * DAY;
    assert!(reg
        .outbound_confirmed(&peer, expires - PAIR_EXPIRY_MARGIN_SECS - 1)
        .is_some());
    assert!(reg
        .outbound_confirmed(&peer, expires - PAIR_EXPIRY_MARGIN_SECS)
        .is_none());
    reg.drop_outbound(&peer);
    assert!(reg.outbound_confirmed(&peer, NOW).is_none());
}

#[test]
fn prune_erases_expired_pairs_in_both_directions() {
    let mut reg = PairRegistry::default();
    reg.accept_inbound(inbound(1, 1, NOW, CO), NOW);
    let mut short = inbound(2, 2, NOW, CO);
    short.expires_at = NOW + 5;
    reg.accept_inbound(short, NOW);
    let peer = addr(9);
    let mut gone = outbound(3, NOW);
    gone.expires_at = NOW + 5;
    reg.start_outbound(peer, gone);
    reg.start_outbound(addr(10), outbound(4, NOW));

    reg.prune(NOW + 5);
    assert_eq!(reg.inbound_len(), 1);
    assert!(reg.inbound(&pair_id(&seed(1))).is_some());
    assert!(
        !reg.outbound.contains_key(&peer),
        "empty peer entry removed"
    );
    assert!(reg.outbound.contains_key(&addr(10)));
}

#[test]
fn use_marks_the_registry_dirty_only_past_the_write_threshold() {
    let mut reg = PairRegistry::default();
    reg.accept_inbound(inbound(1, 1, NOW, CO), NOW);
    assert!(reg.take_dirty(), "the transfer itself is written");
    let id = pair_id(&seed(1));
    let step = PAIR_LAST_USED_WRITE_SECS;
    reg.inbound_seed(&id, NOW + step);
    assert!(
        !reg.take_dirty(),
        "a use within the threshold stays in memory"
    );
    reg.inbound_seed(&id, NOW + step + 1);
    assert!(reg.take_dirty());
    assert!(!reg.take_dirty(), "taken");
    reg.inbound_seed(&id, NOW + 2 * step);
    assert!(
        !reg.take_dirty(),
        "measured from the value marked for write"
    );

    let mut back = PairRegistry::from_bytes(&reg.to_bytes()).unwrap();
    back.inbound_seed(&id, NOW + 2 * step + 1);
    assert!(!back.take_dirty(), "measured from the value read back");
}

/// §6: every change the sidecar must carry marks the registry dirty; a
/// call that changes nothing does not.
#[test]
fn every_change_marks_the_registry_dirty() {
    let mut reg = PairRegistry::default();
    let peer = addr(9);

    assert!(matches!(
        reg.accept_inbound(inbound(1, 1, NOW, CO), NOW),
        InboundOutcome::Stored
    ));
    assert!(reg.take_dirty(), "stored");
    reg.accept_inbound(inbound(1, 1, NOW, CO), NOW);
    assert!(!reg.take_dirty(), "a replay changes nothing");

    reg.reclassify(&addr(1), CONTACT);
    assert!(reg.take_dirty(), "reclassified");
    reg.reclassify(&addr(1), CONTACT);
    assert!(!reg.take_dirty(), "same trust");

    reg.start_outbound(peer, outbound(2, NOW));
    assert!(reg.take_dirty(), "outbound started");
    assert!(reg.confirm_outbound(&peer, &pair_ack(&seed(2))));
    assert!(reg.take_dirty(), "outbound confirmed");
    assert!(!reg.confirm_outbound(&peer, &pair_ack(&seed(3))));
    assert!(!reg.take_dirty(), "no pair matched");

    reg.prune(NOW);
    assert!(!reg.take_dirty(), "nothing expired");
    reg.prune(NOW + 21 * DAY);
    assert!(reg.take_dirty(), "both directions expired");

    reg.start_outbound(peer, outbound(4, NOW));
    reg.take_dirty();
    reg.drop_outbound(&peer);
    assert!(reg.take_dirty(), "outbound dropped");
    reg.drop_outbound(&peer);
    assert!(!reg.take_dirty(), "nothing to drop");

    reg.mark_dirty();
    assert!(reg.take_dirty(), "a failed write hands the mark back");
}

/// A node booted locked keeps pairs in memory; at unlock they join the
/// pairs read from disk under the same rules, and nothing is lost.
#[test]
fn absorbing_memory_pairs_keeps_the_pairs_on_disk() {
    let peer = addr(9);
    let mut disk = PairRegistry::default();
    disk.accept_inbound(inbound(1, 1, NOW, CO), NOW);
    disk.start_outbound(peer, outbound(2, NOW));
    assert!(disk.confirm_outbound(&peer, &pair_ack(&seed(2))));
    disk.take_dirty();

    let mut memory = PairRegistry::default();
    memory.accept_inbound(inbound(3, 3, NOW + 10, CONTACT), NOW + 10);
    memory.accept_inbound(inbound(1, 1, NOW, CO), NOW + 10);
    memory.start_outbound(peer, outbound(4, NOW + 10));

    disk.absorb(memory, NOW + 10);
    assert_eq!(disk.inbound_len(), 2);
    assert!(disk.inbound(&pair_id(&seed(3))).is_some());
    assert_eq!(
        disk.outbound_confirmed(&peer, NOW + 10)
            .map(|p| p.seed.clone()),
        Some(seed(2))
    );
    assert_eq!(
        disk.outbound_pending(&peer, NOW + 10)
            .map(|p| p.seed.clone()),
        Some(seed(4))
    );
    assert!(disk.is_dirty());
}

#[test]
fn a_restart_after_a_day_of_activity_leaves_the_pair_active() {
    let mut reg = PairRegistry::default();
    reg.accept_inbound(inbound(1, 1, NOW, CO), NOW);
    let id = pair_id(&seed(1));
    let mut on_disk = reg.to_bytes();
    let hour = 60 * 60;
    let last_use = NOW + 25 * hour;
    for t in (NOW + hour..=last_use).step_by(hour as usize) {
        reg.inbound_seed(&id, t);
        if reg.take_dirty() {
            on_disk = reg.to_bytes();
        }
    }

    let back = PairRegistry::from_bytes(&on_disk).unwrap();
    let restored = back.inbound(&id).unwrap().last_used;
    assert!(
        last_use - restored <= PAIR_LAST_USED_WRITE_SECS,
        "restored last_used {restored} lags the last use {last_use}"
    );
    assert!(last_use + hour - restored < PAIR_EVICT_IDLE_SECS);
}

#[test]
fn roundtrip_keeps_every_field() {
    let mut reg = PairRegistry::default();
    reg.accept_inbound(inbound(1, 1, NOW, STRANGER), NOW);
    reg.accept_inbound(inbound(2, 2, NOW + 3, CO), NOW);
    reg.accept_inbound(inbound(5, 5, NOW + 4, CONTACT), NOW);
    reg.inbound_seed(&pair_id(&seed(2)), NOW + 77);
    reg.start_outbound(addr(9), outbound(3, NOW));
    reg.confirm_outbound(&addr(9), &pair_ack(&seed(3)));
    reg.start_outbound(addr(9), outbound(4, NOW + 1));

    let back = PairRegistry::from_bytes(&reg.to_bytes()).unwrap();
    assert_eq!(back.inbound_len(), 3);
    for (id, pair) in &reg.inbound {
        let got = back.inbound(id).unwrap();
        assert!(pair_seeds_equal(&got.seed, &pair.seed));
        assert_eq!(
            (
                got.sender,
                got.established_at,
                got.expires_at,
                got.trust,
                got.last_used
            ),
            (
                pair.sender,
                pair.established_at,
                pair.expires_at,
                pair.trust,
                pair.last_used
            )
        );
    }
    let pairs = &back.outbound[&addr(9)];
    assert_eq!(pairs.len(), 2);
    assert_eq!(
        pairs
            .iter()
            .map(|p| (p.confirmed, p.established_at, p.expires_at, *p.seed))
            .collect::<Vec<_>>(),
        reg.outbound[&addr(9)]
            .iter()
            .map(|p| (p.confirmed, p.established_at, p.expires_at, *p.seed))
            .collect::<Vec<_>>()
    );
    assert!(PairRegistry::from_bytes(&PairRegistry::default().to_bytes()).is_ok());
}

#[test]
fn malformed_bytes_are_refused() {
    let mut reg = PairRegistry::default();
    reg.accept_inbound(inbound(1, 1, NOW, CO), NOW);
    reg.start_outbound(addr(9), outbound(3, NOW));
    let good = reg.to_bytes();
    assert_eq!(
        PairRegistry::from_bytes(&[]).err(),
        Some(PairRegistryError::Malformed { at: 0 })
    );
    let mut v1 = good.to_vec();
    v1[0] = 1;
    assert_eq!(
        PairRegistry::from_bytes(&v1).err(),
        Some(PairRegistryError::UnsupportedVersion { got: 1 })
    );
    // The trust byte closes the single inbound entry.
    let trust_at = 1 + 4 + INBOUND_ENTRY_LEN - 1;
    let mut bad_trust = good.to_vec();
    bad_trust[trust_at] = 3;
    assert_eq!(
        PairRegistry::from_bytes(&bad_trust).err(),
        Some(PairRegistryError::Malformed { at: trust_at })
    );
    for cut in 1..good.len() {
        assert!(
            PairRegistry::from_bytes(&good[..cut]).is_err(),
            "cut at {cut}"
        );
    }
    let mut long = good.to_vec();
    long.push(0);
    assert!(PairRegistry::from_bytes(&long).is_err(), "trailing byte");
    // A count that promises more entries than the bytes hold.
    let mut huge = vec![PAIR_REGISTRY_FORMAT_VER];
    huge.extend_from_slice(&u32::MAX.to_be_bytes());
    assert!(PairRegistry::from_bytes(&huge).is_err());
}
