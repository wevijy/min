// SPDX-License-Identifier: Apache-2.0
use super::*;

fn n(i: u32) -> NodeId {
    NodeId(i)
}

/// Owner 0 with members 1, 2, 3; one post from 0 at 1 000 ms.
fn one_post() -> GroupLedger {
    let mut ledger = GroupLedger::default();
    ledger.created(n(0), &[n(1), n(2), n(3)]);
    ledger.posted(n(0), Some("g-0-1000".into()), 1_000);
    ledger
}

#[test]
fn no_post_no_report() {
    let mut ledger = GroupLedger::default();
    ledger.created(n(0), &[n(1)]);
    assert_eq!(ledger.report(), None);
}

#[test]
fn each_member_counts_once_at_its_first_copy() {
    let mut ledger = one_post();
    ledger.arrived("g-0-1000", n(1), 1_400);
    ledger.arrived("g-0-1000", n(1), 9_000);
    ledger.arrived("g-0-1000", n(2), 3_000);
    let report = ledger.report().expect("one post");
    assert_eq!(report.expected, 3);
    assert_eq!(
        report.delivered, 2,
        "the second copy at 1 is not a delivery"
    );
    assert!((report.delivery_ratio - 2.0 / 3.0).abs() < 1e-9);
    let latency = report.latency.expect("two arrivals");
    assert_eq!((latency.count, latency.max_ms), (2, 2_000));
}

/// An arrival at a node outside the group, or of another marker, is no
/// delivery of this post.
#[test]
fn stray_arrivals_do_not_count() {
    let mut ledger = one_post();
    ledger.arrived("g-0-1000", n(7), 1_200);
    ledger.arrived("g-0-1000", n(0), 1_200);
    ledger.arrived("g-0-5000", n(1), 1_200);
    assert_eq!(ledger.report().expect("one post").delivered, 0);
}

/// A member's post goes to the owner and the other members.
#[test]
fn a_member_posts_to_the_rest() {
    let mut ledger = GroupLedger::default();
    ledger.created(n(0), &[n(1), n(2)]);
    ledger.posted(n(2), Some("g-2-500".into()), 500);
    for node in [0, 1, 2] {
        ledger.arrived("g-2-500", n(node), 700);
    }
    let report = ledger.report().expect("one post");
    assert_eq!((report.expected, report.delivered), (2, 2));
}

/// A post the harness could not issue keeps its recipients in `expected`:
/// for the writer it did not arrive.
#[test]
fn a_skipped_post_is_undelivered() {
    let mut ledger = one_post();
    ledger.posted(n(0), None, 2_000);
    ledger.arrived("g-0-1000", n(1), 1_100);
    let report = ledger.report().expect("two posts");
    assert_eq!((report.posts, report.skipped), (2, 1));
    assert_eq!((report.expected, report.delivered), (6, 1));
}
