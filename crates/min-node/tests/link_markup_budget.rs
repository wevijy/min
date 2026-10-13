// SPDX-License-Identifier: Apache-2.0
//! `LINK-BUDGET-PRODUCT` — measurement BEFORE code: what the Link's MARKUP costs,
//! if the adversary sends only announcements and not a single byte of body.
//!
//! The backlog line holds two numbers and requires checking them by measurement, not by
//! arithmetic. The second — "≈574 KB per Link before a single body byte, ×256 ≈
//! 143 MiB at the cost of ≈2048 announcements" — is derived from the sizes of the types
//! (`Option<Vec<u8>>` 24 B + `Option<[u8;4]>` 5 B per part), i.e. it is a
//! **prediction**, not an instrument reading. Here it is checked.
//!
//! # Pre-registration (both outcomes named BEFORE the run)
//!
//! · markup **≥ 400 KB** per Link ⇒ the order of magnitude in the backlog is right,
//!   the cheap half of the attack really is markup, and the fix must see it **before**
//!   allocating buffers;
//! · markup **< 100 KB** ⇒ the backlog number is wrong by an order of magnitude, the priority
//!   between the two halves (2 GiB of bodies versus markup) flips, and
//!   the fix's design is reconsidered;
//! · **between 100 and 400 KB** ⇒ the backlog number is corrected by measurement, the class stays.
//!
//! # What this instrument measures and what it does NOT measure
//!
//! It measures: the bytes actually allocated on the heap by the receivers that the Link keeps
//! alive — the same `ResourceReceiver::accept(&adv, SDU)` that `resource_session.rs:275`
//! calls, and the same live receivers as are counted by
//! `incoming_declared_bytes()`.
//!
//! NOT measured: the overhead of the `incoming` map itself in `ResourceSession`
//! (tens of bytes per entry) and the cost of parsing a packet. Both are two orders of magnitude
//! below the measured quantity and do not move the conclusion the other way; they are named so
//! that a zero for them is not read as "they do not exist".

// Printing to stdout is the PURPOSE of the file (measurement bench), not a debug trace.
#![allow(clippy::print_stdout)]
// `unsafe` here is the mandatory form of `GlobalAlloc`; without it the allocator cannot be
// hooked up, and without it the measurement would degenerate into arithmetic over `size_of` —
// exactly what this file checks. Waived for the whole file, not per site:
// there are four sites and all of them are the same implementation of one trait.
// The claim at `discovery.rs:100` about "the only `unsafe` in the workspace's PRODUCTION code"
// is not touched by this — here it is a test.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use min_node::resource_session::{MAX_INCOMING_BYTES, MAX_INCOMING_RESOURCES};
use min_packet::resource::{ResourceAdvertisement, MAPHASH_LEN, RESOURCE_HASH_LEN};
use min_resource::consts::{MAX_TRANSFER_SIZE, SDU};
use min_resource::receiver::ResourceReceiver;

/// Counting allocator: the instrument measures ALLOCATED bytes, not the sizes of types.
///
/// The difference is fundamental: arithmetic over `size_of` sees neither the rounding of the
/// allocator, nor a second vector, nor that `vec![None; n]` allocates all at once rather than
/// as the parts arrive. This is exactly the difference we check.
struct Counting;

static ALLOCATED: AtomicUsize = AtomicUsize::new(0);
static FREED: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCATED.fetch_add(l.size(), Ordering::Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        FREED.fetch_add(l.size(), Ordering::Relaxed);
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: Counting = Counting;

/// Bytes currently held (allocated minus freed).
fn held() -> usize {
    ALLOCATED.load(Ordering::Relaxed) - FREED.load(Ordering::Relaxed)
}

/// An announce of `size` bytes. `m` is empty deliberately: this is the CHEAPEST kind of
/// announce for the adversary, and we are pricing the attack, not typical
/// traffic.
fn advertisement(size: usize, tag: u8) -> ResourceAdvertisement {
    ResourceAdvertisement {
        t: size as u64,
        d: size as u64,
        n: size.div_ceil(SDU) as u64,
        h: vec![tag; RESOURCE_HASH_LEN],
        r: vec![tag; MAPHASH_LEN],
        o: vec![tag; RESOURCE_HASH_LEN],
        i: 1,
        l: 1,
        q: None,
        f: 0,
        m: Vec::new(),
    }
}

/// One arm: fill the Link's budget with announces of `each` bytes and measure
/// how much heap that held.
struct Arm {
    receivers: usize,
    declared: usize,
    parts: usize,
    held_bytes: usize,
}

fn fill_budget(each: usize) -> Arm {
    // Announces are built BEFORE the snapshot: their own allocation does not belong to the
    // receivers' markup.
    let mut advs = Vec::new();
    let mut declared = 0usize;
    while declared + each <= MAX_INCOMING_BYTES && advs.len() < MAX_INCOMING_RESOURCES {
        advs.push(advertisement(each, advs.len() as u8));
        declared += each;
    }

    let before = held();
    let mut live: Vec<ResourceReceiver> = Vec::with_capacity(advs.len());
    for adv in &advs {
        live.push(ResourceReceiver::accept(adv, SDU).expect("announce within the caps"));
    }
    let after = held();

    let parts: usize = live.iter().map(|r| r.parts().1).sum();
    let arm = Arm {
        receivers: live.len(),
        declared: live.iter().map(|r| r.declared_size()).sum(),
        parts,
        held_bytes: after - before,
    };
    drop(live);
    arm
}

fn report(name: &str, a: &Arm) {
    println!("\n-- {name} --");
    println!("receivers alive        : {}", a.receivers);
    println!(
        "declared bytes         : {} ({:.2} MiB)",
        a.declared,
        a.declared as f64 / 1048576.0
    );
    println!("parts declared         : {}", a.parts);
    println!(
        "retained heap          : {} B ({:.1} KiB)",
        a.held_bytes,
        a.held_bytes as f64 / 1024.0
    );
    println!(
        "per part              : {:.1} B",
        a.held_bytes as f64 / a.parts.max(1) as f64
    );
    println!(
        "× MAX_RESPONDER_LINKS  : {:.1} MiB",
        a.held_bytes as f64 * min_node::link::state::MAX_RESPONDER_LINKS as f64 / 1048576.0
    );
}

#[test]
fn markup_alone_costs_this_much_per_link() {
    // Positive control: the instrument is alive and sees allocation. Without it a zero
    // below would be indistinguishable from "the counter is not connected".
    let probe_before = held();
    let probe: Vec<u8> = vec![7u8; 1_000_000];
    let probe_delta = held() - probe_before;
    assert!(
        probe_delta >= 1_000_000,
        "INSTRUMENT BROKEN: one million bytes gave a growth of {probe_delta} — \
         the allocation counter does not see allocations, so any number below is meaningless"
    );
    drop(probe);

    println!("== Link markup from single announces ==");
    println!("SDU                    : {SDU}");
    println!("MAX_INCOMING_BYTES     : {MAX_INCOMING_BYTES}");
    println!("MAX_INCOMING_RESOURCES : {MAX_INCOMING_RESOURCES}");
    println!("MAX_TRANSFER_SIZE      : {MAX_TRANSFER_SIZE}");
    println!("allocator control      : {probe_delta} B for requested 1 000 000");

    // Arm A — large transfers: few receivers, many parts.
    let a = fill_budget(MAX_TRANSFER_SIZE);
    report("arm A: announcements at MAX_TRANSFER_SIZE", &a);

    // Arm B — small: receivers as many as the COUNT cap lets through.
    // Discriminator: if markup depends on the number of receivers rather than on the sum
    // of declared bytes, the arms will diverge.
    let b = fill_budget(MAX_INCOMING_BYTES / MAX_INCOMING_RESOURCES);
    report("arm B: announcements at budget/count-ceiling", &b);

    println!("\n=== pre-registration verdict ===");
    let worst = a.held_bytes.max(b.held_bytes);
    println!(
        "worst arm              : {worst} B ({:.1} KiB)",
        worst as f64 / 1024.0
    );
    println!(
        "backlog forecast       : ≈574 KiB (20262 parts × 29 B) — divergence {:+.1}%",
        100.0 * (worst as f64 / (574.0 * 1024.0) - 1.0)
    );

    // Arm C — the PRODUCT, measured by the instrument rather than multiplied. Exactly this is
    // what the backlog line requires: "check by measurement, not arithmetic". The difference
    // is not cosmetic — multiplication silently assumes the 256-th Link costs
    // the same as the first.
    let links = min_node::link::state::MAX_RESPONDER_LINKS;
    let each = MAX_INCOMING_BYTES / MAX_INCOMING_RESOURCES;
    let mut advs = Vec::new();
    let mut declared_one = 0usize;
    while declared_one + each <= MAX_INCOMING_BYTES && advs.len() < MAX_INCOMING_RESOURCES {
        advs.push(advertisement(each, advs.len() as u8));
        declared_one += each;
    }
    let before = held();
    let mut park: Vec<Vec<ResourceReceiver>> = Vec::with_capacity(links);
    for _ in 0..links {
        let mut one = Vec::with_capacity(advs.len());
        for adv in &advs {
            one.push(ResourceReceiver::accept(adv, SDU).expect("within the caps"));
        }
        park.push(one);
    }
    let product = held() - before;
    let live_links = park.len();
    let live_receivers: usize = park.iter().map(Vec::len).sum();
    let live_parts: usize = park
        .iter()
        .flat_map(|v| v.iter())
        .map(|r| r.parts().1)
        .sum();
    drop(park);

    println!("\n-- arm C: product, measured by the instrument --");
    println!("Links filled           : {live_links} of {links}");
    println!("receivers alive        : {live_receivers}");
    println!("parts declared         : {live_parts}");
    println!(
        "retained heap          : {product} B ({:.1} MiB)",
        product as f64 / 1048576.0
    );
    println!(
        "product predicted      : {:.1} MiB — divergence {:+.2}%",
        b.held_bytes as f64 * links as f64 / 1048576.0,
        100.0 * (product as f64 / (b.held_bytes as f64 * links as f64) - 1.0)
    );
    println!(
        "bodies, if sent        : {:.2} GiB",
        (live_links * MAX_INCOMING_BYTES) as f64 / 1073741824.0
    );
    assert_eq!(
        live_links, links,
        "PROOF OF EXECUTION: packed {live_links} Links out of {links} — \
         the product was measured on the wrong scene"
    );

    // `markup_bytes_for` — the formula the budget will use. Here it is checked NOT against itself
    // (it is derived from `size_of`), but against the allocator. The check is not circular
    // for exactly that reason.
    //
    // The dangerous direction is named: a formula that UNDER-states markup would make the
    // budget count the attack as cheaper than it is and let too much through.
    // Over-stating is safe — it is merely more conservative.
    println!("\n-- formula vs allocator --");
    for (name, arm, each) in [
        ("arm A", &a, MAX_TRANSFER_SIZE),
        ("arm B", &b, MAX_INCOMING_BYTES / MAX_INCOMING_RESOURCES),
    ] {
        let predicted = min_node::resource_session::markup_bytes_for(arm.declared, SDU);
        let ratio = predicted as f64 / arm.held_bytes as f64;
        println!(
            "{name} (at {each} B each): formula {predicted} B vs measured {} B — {:.1}%",
            arm.held_bytes,
            100.0 * ratio
        );
        assert!(
            (0.85..=1.15).contains(&ratio),
            "the formula diverged from the allocator by {:.1}% — it no longer describes \
             the mechanism, and a budget built on top of it would count the wrong thing",
            100.0 * (ratio - 1.0)
        );
    }

    // Pre-registration, arm "≥ 400 KB". This is a MEASUREMENT of the defect, not an acceptance of
    // the fix: the arm must turn red when the global budget starts seeing the markup.
    // It turned red — so the MEASUREMENT is corrected and an acceptance bound is introduced,
    // not the threshold loosened.
    assert!(
        worst >= 400 * 1024,
        "markup per Link {worst} B — less than 400 KiB, so the second arm of the pre-registration \
         fired: the backlog number is wrong by an order of magnitude and the priority \
         between the two halves of the attack is reversed"
    );
    assert!(
        a.parts > 0 && b.parts > 0,
        "PROOF OF EXECUTION: the arm declared no parts ({} and {}) — \
         the budget was not filled, and the number above means nothing",
        a.parts,
        b.parts
    );
}
