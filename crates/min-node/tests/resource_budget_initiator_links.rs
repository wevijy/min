// SPDX-License-Identifier: Apache-2.0
//! TASK-328 `RESOURCE-INITIATOR-LINK-BUDGET`: is the sum of incoming Resources
//! held on **initiator** Links bounded?
//!
//! The global budget (`resource_budget.rs`) gates only responder Links; the
//! per-Link cap (`MAX_INCOMING_BYTES`) bounds each Link alone. No constant
//! bounds the number of initiator Links (there is no `MAX_RESPONDER_LINKS`
//! counterpart), and a peer we opened a Link to may still advertise to us. The
//! scene: K initiator Links, each receives one advertisement it accepts and
//! then holds (the parts never come), all on one node budget.
//!
//! # Pre-registration
//!
//! · **counterfactual `GlobalRxBudget::unlimited()`**: all K are accepted — the
//!   arm proves the scene reaches the admission at all;
//! · **product**: the occupancy of initiator Links stops at the initiator
//!   ceiling; if it does not, the sum is bounded only by K × 8 MiB, that is,
//!   by nothing.
//!
//! The second test pins why initiator Links do not simply share the responder
//! ceiling: a responder flood holding the whole `cap` must not refuse the
//! node's own transfers.

use min_node::events::LinkRole;
use min_node::resource_budget::{GlobalRxBudget, INITIATOR_CEILING_FACTOR};
use min_node::resource_session::ResourceLinkContext;

const DK: [u8; 64] = [0x3Du8; 64];

/// An incompressible body ⇒ the declared size does not collapse under zstd.
fn body() -> Vec<u8> {
    let mut v = vec![0u8; 8192];
    let mut s: u32 = 0x9E37_79B9;
    for x in v.iter_mut() {
        s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *x = (s >> 24) as u8;
    }
    v
}

/// One Link whose receiving side has role `rx_role`: the peer advertises one
/// Resource, the receiver processes only the ADV and holds the transfer.
/// Returns whether the receiver accepted it.
fn advertise_and_hold(
    n: u16,
    rx_role: LinkRole,
    budget: &mut GlobalRxBudget,
    held: &mut Vec<ResourceLinkContext>,
) -> bool {
    let tx_role = match rx_role {
        LinkRole::Initiator => LinkRole::Responder,
        LinkRole::Responder => LinkRole::Initiator,
    };
    let mut link_id = [0u8; 16];
    link_id[..2].copy_from_slice(&n.to_be_bytes());
    link_id[2] = rx_role as u8;
    let mut tx = ResourceLinkContext::new(DK, link_id, tx_role, min_packet::RNS_MTU);
    let mut rx = ResourceLinkContext::new(DK, link_id, rx_role, min_packet::RNS_MTU);
    let nonce = n.to_be_bytes();
    let (ctx, adv) = tx
        .start_send_tracked(
            &body(),
            &[nonce[0], nonce[1], 1, 2],
            &[nonce[0], nonce[1], 9, 8],
            format!("snd-{n}"),
            n as i64,
        )
        .expect("start_send_tracked")
        .expect("not queued");
    let r = rx.on_link_packet_budgeted(ctx, &adv, 0.0, budget);
    held.push(rx);
    r.accepted > 0
}

fn declared_of_one() -> usize {
    let mut probe = GlobalRxBudget::unlimited();
    let mut held = Vec::new();
    assert!(advertise_and_hold(
        0,
        LinkRole::Initiator,
        &mut probe,
        &mut held
    ));
    probe.level()
}

#[test]
fn incoming_resources_on_initiator_links_are_bounded_by_the_node_budget() {
    let declared = declared_of_one();
    assert!(
        declared >= 8192,
        "declared {declared} B — the body compressed"
    );
    // Room for 4 held transfers under the node ceiling; K well past any
    // ceiling the budget can derive from it.
    let cap = 4 * declared;
    const K: u16 = 64;

    let counterfactual = {
        let mut budget = GlobalRxBudget::unlimited();
        let mut held = Vec::new();
        (1..=K)
            .filter(|&n| advertise_and_hold(n, LinkRole::Initiator, &mut budget, &mut held))
            .count()
    };
    assert_eq!(
        counterfactual, K as usize,
        "without a ceiling every initiator Link accepts"
    );

    let mut budget = GlobalRxBudget::with_refill(cap, 0);
    let mut held = Vec::new();
    let accepted = (1..=K)
        .filter(|&n| advertise_and_hold(n, LinkRole::Initiator, &mut budget, &mut held))
        .count();
    assert!(
        accepted < K as usize,
        "all {K} initiator Links accepted, {} B held against a cap of {cap} B — \
         the sum is bounded by nothing",
        budget.level()
    );
    let ceiling = INITIATOR_CEILING_FACTOR * cap;
    assert!(
        budget.level() <= ceiling,
        "initiator Links hold {} B over the node ceiling {ceiling} B",
        budget.level()
    );
}

#[test]
fn a_responder_flood_holding_the_whole_cap_does_not_refuse_the_nodes_own_transfers() {
    let declared = declared_of_one();
    let cap = 4 * declared;
    let mut budget = GlobalRxBudget::with_refill(cap, 0);
    let mut held = Vec::new();

    // The flood: responder Links advertise until the ceiling refuses them.
    let flood = (1..=64u16)
        .filter(|&n| advertise_and_hold(n, LinkRole::Responder, &mut budget, &mut held))
        .count();
    assert_eq!(
        flood, 4,
        "the responder ceiling holds exactly cap / declared"
    );
    assert!(!budget.can_admit(declared), "the responder ceiling is full");

    // The node's own Link: the peer's advertisement still fits.
    assert!(
        advertise_and_hold(1000, LinkRole::Initiator, &mut budget, &mut held),
        "a responder flood starved an initiator Link"
    );
}
