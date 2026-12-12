// SPDX-License-Identifier: Apache-2.0
//! `LINK-BUDGET-PRODUCT` — the REACHABILITY instrument: how many of
//! `MAX_RESPONDER_LINKS` unsolicited sessions the adversary actually drives to
//! `accept` through the **production** node path — registry, handshake, eviction.
//!
//! A separate question from `link_markup_budget.rs`. That one counts what the
//! state costs (619.5 KiB per Link, 154.9 MiB for 256); this one asks **whether it is
//! reachable at all**. The cost measurement built 256 receivers directly, bypassing the registry;
//! here every session goes through `handle_incoming_link_request` (the same call as
//! `node.rs`) and `on_link_packet` (the same as Resource reception in the tick), and
//! the registry evicts the excess itself by `responder_victim`.
//!
//! # Pre-registration (both outcomes named BEFORE the run)
//!
//! · up to `accept` **exactly `MAX_RESPONDER_LINKS`** simultaneous receivers arrive,
//!   and the peak markup grows with their number ⇒ the product is
//!   REACHABLE through a live node, the slice premise is confirmed, the fix is needed;
//! · **substantially fewer** arrive (the registry chokes earlier, eviction drops
//!   the satellites more aggressively than expected) ⇒ the slice premise is weakened, and before
//!   building a budget, one must reconsider what exactly it catches.
//!
//! This is a MEASUREMENT of the defect, not an acceptance of the fix. Today there is no
//! global budget,
//! so the arm asserts TODAY's (vulnerable) behaviour: all 256 sessions coexist. When the budget
//! is in place the number will drop — and the arm will turn red with the text
//! "the MEASUREMENT is to be corrected": that will be the acceptance of the fix, on a
//! separate tree.

// Printing to stdout is the purpose of the file (the measurement stand).
#![allow(clippy::print_stdout)]

use min_identity::{Destination, PrivateIdentity};
use min_node::events::LinkRole;
use min_node::handlers::handle_incoming_link_request;
use min_node::link::initiator::build_direct_link_request;
use min_node::link::state::{LinkRegistry, MAX_RESPONDER_LINKS};
use min_node::resource_budget::GlobalRxBudget;
use min_node::resource_session::{
    markup_bytes_for, ResourceLinkContext, MAX_INCOMING_BYTES, MAX_INCOMING_RESOURCES,
};
use min_node::Clock;
use min_packet::resource::{
    ResourceAdvertisement, MAPHASH_LEN, RESOURCE_ADV_CONTEXT, RESOURCE_HASH_LEN,
};
use min_resource::consts::SDU;
use min_transport::{Transport, TransportAddr};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

struct MockTransport {
    sent: Arc<Mutex<usize>>,
}

impl Transport for MockTransport {
    async fn broadcast(&self, _bytes: Vec<u8>) -> usize {
        0
    }
    async fn broadcast_except(&self, _except: TransportAddr, _bytes: Vec<u8>) -> usize {
        0
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> std::io::Result<()> {
        *self.sent.lock().unwrap() += 1;
        Ok(())
    }
    async fn recv(&mut self) -> Option<min_transport::TransportEvent> {
        None
    }
}

fn from_addr() -> TransportAddr {
    TransportAddr::Tcp("127.0.0.1:4242".parse().unwrap())
}

/// A declaration of `size` bytes; `m` is empty — the cheapest form for the adversary,
/// with no body. `tag` separates the resource hashes, otherwise the receiver would consider them
/// one Resource.
fn advertisement(size: usize, tag0: u8, tag1: u8) -> ResourceAdvertisement {
    ResourceAdvertisement {
        t: size as u64,
        d: size as u64,
        n: size.div_ceil(SDU) as u64,
        h: {
            let mut v = vec![tag0; RESOURCE_HASH_LEN];
            v[1] = tag1;
            v
        },
        r: vec![tag0; MAPHASH_LEN],
        o: vec![tag0; RESOURCE_HASH_LEN],
        i: 1,
        l: 1,
        q: None,
        f: 0,
        m: Vec::new(),
    }
}

#[tokio::test]
async fn how_many_unsolicited_sessions_reach_accept_through_a_live_node() {
    let clock = Clock::real();
    let responder = PrivateIdentity::generate();
    let dest = Destination::single_input(&responder.public(), "lxmf", &["delivery"]).unwrap();
    let sent = Arc::new(Mutex::new(0usize));
    let transport = MockTransport { sent: sent.clone() };
    let mut registry = LinkRegistry::new();

    // A companion of the registry owned by node_loop: a map of Resource contexts by
    // link_id. On eviction node_loop drops its entry
    // (`forget_link_satellites`) — we reproduce that here, otherwise the instrument would
    // measure a state that a live node never has.
    let mut resource_links: HashMap<[u8; 16], ResourceLinkContext> = HashMap::new();

    const EXTRA: usize = 64;
    let flood = MAX_RESPONDER_LINKS + EXTRA;
    let mut evictions = 0u64;

    // Phase 1 — handshake flood. We only bring sessions up; the registry evicts the
    // excess itself. Each live session's key is stored alongside its context.
    let mut keys: HashMap<[u8; 16], [u8; 64]> = HashMap::new();
    for _ in 0..flood {
        let built = build_direct_link_request(dest.hash, responder.public().to_bytes());
        let outcome = handle_incoming_link_request(
            clock,
            &built.lr,
            &responder,
            &dest,
            None,
            &transport,
            from_addr(),
            &mut registry,
        )
        .await
        .expect("LR addressed to us => session established");

        if let Some(ev) = outcome.evicted_link_id {
            resource_links.remove(&ev);
            keys.remove(&ev);
            evictions += 1;
        }

        let dk = registry
            .derived_key(&outcome.link_id)
            .expect("session just registered");
        keys.insert(outcome.link_id, *dk);
        resource_links.insert(
            outcome.link_id,
            ResourceLinkContext::new(
                dk,
                outcome.link_id,
                LinkRole::Responder,
                min_packet::RNS_MTU,
            ),
        );
    }

    // Phase 2 — on EVERY surviving Link fill the byte budget with small
    // announcements. This is an attack shape maximizing the MARKUP (many parts),
    // not the shape maximizing declared bodies. Each ADV goes through the same
    // `on_link_packet` as production reception.
    let each = MAX_INCOMING_BYTES / MAX_INCOMING_RESOURCES;
    let mut accepted_total = 0u64;
    let mut refused_total = 0u64;
    let live_ids: Vec<[u8; 16]> = resource_links.keys().copied().collect();
    for (link_no, link_id) in live_ids.iter().enumerate() {
        let dk = keys[link_id];
        let rctx = resource_links.get_mut(link_id).expect("live Link");
        for adv_no in 0..MAX_INCOMING_RESOURCES {
            let adv = advertisement(each, link_no as u8, adv_no as u8);
            let sealed = min_crypto::seal_link(
                &dk,
                link_id,
                LinkRole::Initiator.tx_dir(),
                RESOURCE_ADV_CONTEXT,
                0,
                &adv.pack(0),
            );
            let r = rctx.on_link_packet(RESOURCE_ADV_CONTEXT, &sealed, 0.0);
            accepted_total += r.accepted;
            refused_total += r.refused_oversize + r.refused_sessions + r.refused_bytes;
        }
    }

    // Peak of simultaneous: live receivers across all live Links.
    let live_links = resource_links.len();
    let live_receivers: usize = resource_links.values().map(|c| c.incoming_count()).sum();
    let declared: usize = resource_links
        .values()
        .map(|c| c.incoming_declared_bytes())
        .sum();
    let markup = markup_bytes_for(declared, SDU);

    println!("== reachability of the product via a live node ==");
    println!("MAX_RESPONDER_LINKS      : {MAX_RESPONDER_LINKS}");
    println!("LR flood                 : {flood} ({MAX_RESPONDER_LINKS} + {EXTRA})");
    println!("LP sent                  : {}", *sent.lock().unwrap());
    println!("evictions                : {evictions}");
    println!("accept total (counter)   : {accepted_total}");
    println!("refused (all causes)     : {refused_total}");
    println!("live Links               : {live_links}");
    println!("live receivers           : {live_receivers}");
    println!(
        "declared bytes           : {declared} ({:.2} MiB)",
        declared as f64 / 1048576.0
    );
    println!(
        "markup (formula)         : {markup} B ({:.1} MiB)",
        markup as f64 / 1048576.0
    );

    // Proof of execution: without it a zero below is indistinguishable from "the instrument did
    // not run the path". Each LR must have an LP sent.
    assert_eq!(
        *sent.lock().unwrap(),
        flood,
        "not every LR got a LinkProof — the handshake path did not run in full"
    );
    // The registry settles EXACTLY at the cap and holds it under continuing flood.
    assert_eq!(
        registry.responder_len(),
        MAX_RESPONDER_LINKS,
        "the registry did not settle at the ceiling"
    );

    // The main number: how many unsolicited receivers COEXIST in the live node.
    // Today — all of them (256 Links × 144 receivers), because
    // there is no global budget; the per-Link cap lets each of them through.
    let expected = MAX_RESPONDER_LINKS * MAX_INCOMING_RESOURCES;
    assert_eq!(
        live_links, MAX_RESPONDER_LINKS,
        "live Links {live_links}, not {MAX_RESPONDER_LINKS} — the registry is not at the ceiling"
    );
    assert_eq!(
        live_receivers, expected,
        "{live_receivers} receivers coexist out of {expected} — if fewer, \
         the slice premise is weakened; if this assert turns red AFTER the budget \
         is built — the MEASUREMENT is fixed, that is the acceptance of the cure"
    );
    // The markup is reachable and matches the independent measurement of cost
    // (link_markup_budget), up to the lower bound of the formula. The formula
    // gives 135.6 MiB at SDU 438: fewer parts per receiver than the 143 MiB at
    // SDU 414 that the old 140 MiB bound was set under (TASK-636).
    assert!(
        markup >= 132 * 1024 * 1024,
        "markup {markup} B < 132 MiB — the product through the live node \
         is unreachable at the expected volume, the slice premise is in doubt"
    );
    // No receiver must hit the BYTE budget: each one, on its own Link, fits into
    // MAX_INCOMING_BYTES. Refusals, if any, are not due to bytes (this confirms that
    // the 256 sessions are held up precisely by the NUMBER of Links,
    // not by the byte cap cutting them down).
    assert!(
        declared <= live_links * MAX_INCOMING_BYTES,
        "the declared bytes exceeded the sum of per-Link budgets — the scene is broken"
    );
}

/// The cap holds the product AND does not leak when the registry evicts.
///
/// Two arms differing by ONE lever — whether the budget is returned on the death of a
/// Link (what `node.rs` does in `forget_link_satellites`). This is the executable
/// pre-registration of the most dangerous spot of the slice:
///
/// · **the `with_release` arm** (production) — the budget `level` tracks the live map:
///   admitted ≈ cap, and `level == Σ live declared`;
/// · **the `without_release` arm** (counterfactual) — the budget is NOT returned on eviction.
///   `level` does NOT go above the cap (it is held by `can_admit` BEFORE the debit), but
///   **gets stuck AT the cap** while the live map empties: the bytes of evicted Links stay
///   occupied forever, and new legitimate Links starve — their ADVs are rejected by the full
///   budget. Exactly the leak that would turn the ceiling into a permanent refusal
///   at the cost of 256 packets of 94 B.
///
/// The counterfactual must show the leak — otherwise the `with_release` arm proves nothing
/// (both green would mean that the return affects nothing).
/// ⚠️ The pre-registration was rewritten by measurement: at first it waited for `level > cap`,
/// but `can_admit` gates before the debit — `level` physically does not exceed the cap.
/// The leak is not in "the field above the cap" but in "the field is stuck, the map starves".
#[tokio::test]
async fn a_cap_holds_the_product_and_does_not_leak_when_the_registry_evicts() {
    // The cap is certainly below the product (2 GiB) and even below one full Link
    // × 8, so that eviction really takes place under load.
    const CAP: usize = 64 * 1024 * 1024;

    async fn run_arm(cap: usize, release_on_evict: bool) -> (usize, usize, u64) {
        let clock = Clock::real();
        let responder = PrivateIdentity::generate();
        let dest = Destination::single_input(&responder.public(), "lxmf", &["delivery"]).unwrap();
        let sent = Arc::new(Mutex::new(0usize));
        let transport = MockTransport { sent: sent.clone() };
        let mut registry = LinkRegistry::new();
        let mut resource_links: HashMap<[u8; 16], ResourceLinkContext> = HashMap::new();
        let mut keys: HashMap<[u8; 16], [u8; 64]> = HashMap::new();
        let mut budget = GlobalRxBudget::new(cap);

        let each = MAX_INCOMING_BYTES / MAX_INCOMING_RESOURCES;
        let flood = MAX_RESPONDER_LINKS + 64;
        let mut refused_global = 0u64;

        for link_no in 0..flood {
            let built = build_direct_link_request(dest.hash, responder.public().to_bytes());
            let outcome = handle_incoming_link_request(
                clock,
                &built.lr,
                &responder,
                &dest,
                None,
                &transport,
                from_addr(),
                &mut registry,
            )
            .await
            .expect("our LR");

            if let Some(ev) = outcome.evicted_link_id {
                if let Some(victim) = resource_links.remove(&ev) {
                    // node.rs does this in forget_link_satellites; the counterfactual is
                    // "forgot to return".
                    if release_on_evict {
                        budget.release(victim.incoming_declared_bytes());
                    }
                    let _ = victim.incoming_count();
                }
                keys.remove(&ev);
            }

            let dk = registry.derived_key(&outcome.link_id).expect("session key");
            keys.insert(outcome.link_id, *dk);
            let mut rctx = ResourceLinkContext::new(
                dk.clone(),
                outcome.link_id,
                LinkRole::Responder,
                min_packet::RNS_MTU,
            );
            // Fill this Link's budget with small announcements via the production
            // budgeted path: the global cap decides how many of them are admitted.
            for adv_no in 0..MAX_INCOMING_RESOURCES {
                let adv = advertisement(each, link_no as u8, adv_no as u8);
                let sealed = min_crypto::seal_link(
                    &dk,
                    &outcome.link_id,
                    LinkRole::Initiator.tx_dir(),
                    RESOURCE_ADV_CONTEXT,
                    0,
                    &adv.pack(0),
                );
                let r =
                    rctx.on_link_packet_budgeted(RESOURCE_ADV_CONTEXT, &sealed, 0.0, &mut budget);
                refused_global += r.refused_global;
            }
            resource_links.insert(outcome.link_id, rctx);
        }

        let live_declared: usize = resource_links
            .values()
            .map(|c| c.incoming_declared_bytes())
            .sum();
        (budget.level(), live_declared, refused_global)
    }

    let (with_level, with_declared, with_refused) = run_arm(CAP, true).await;
    let (without_level, without_declared, _without_refused) = run_arm(CAP, false).await;

    println!("== cap holds and does not leak ==");
    println!("cap                          : {CAP}");
    println!("arm with_release  level     : {with_level}");
    println!("arm with_release  live      : {with_declared}");
    println!("arm with_release  refused   : {with_refused}");
    println!("arm without_release level   : {without_level}");
    println!("arm without_release live    : {without_declared}");

    // Production arm: the budget `level` is NOT above the cap (it is held by `can_admit`) and
    // matches the actual sum over the map — the incremental field has not diverged
    // (the same invariant that `reconcile` in node.rs guards).
    assert!(
        with_level <= CAP,
        "the budget is above the cap ({with_level} > {CAP}) — accounting is broken"
    );
    assert_eq!(
        with_level, with_declared,
        "level {with_level} diverged from the map {with_declared} — the field lied"
    );
    // The cap really cut the product: live admitted is two orders of magnitude less than
    // 2 GiB, and the node KEEPS serving (live load ≈ cap, not zero).
    assert!(
        with_declared <= CAP,
        "live {with_declared} > cap {CAP}: the cap did not fire"
    );
    assert!(
        with_declared >= CAP / 2,
        "with the release the node must hold a live load ≈ cap, but it holds {with_declared}"
    );
    assert!(
        with_refused > 0,
        "no refusal under the global budget — the cap did not engage"
    );

    // Counterfactual: `level` is NOT above the cap (can_admit), but it GOT STUCK on it while
    // the map empties — the field diverged from the map UPWARD. This is the leak that
    // release in forget_link_satellites repairs.
    assert!(
        without_level > without_declared,
        "the control did not show the leak: field {without_level} = map {without_declared}, \
         so the release changes nothing and the with_release arm proves nothing"
    );
    // The consequence of the leak is starvation: new legitimate Links accept almost nothing,
    // because the budget is stuck on the bytes of long-evicted ones.
    assert!(
        without_declared < with_declared,
        "without the release the live load must be SMALLER ({without_declared} \
         not less than {with_declared}) — the node starves on a stuck budget"
    );
}
