// SPDX-License-Identifier: Apache-2.0
//! `METRICS-MIRROR-HAS-NO-GATE`: `Metrics` and `MetricsSnapshot` mirror each other
//! by hand, and `snapshot()` lists the fields one by one without `..Default`.
//!
//! The compiler held exactly one side: a field added only to
//! `MetricsSnapshot` does not compile (the literal must fill every field), while a
//! field added only to `Metrics` compiled **silently** and did not leave the process —
//! the instrument was blind without a single red arm.
//!
//! The second side is now held by two different instruments:
//! - `const _: () = assert!(size_of::<Metrics>() == size_of::<MetricsSnapshot>())`
//!   in `metrics.rs` itself — compile-time, it catches a mismatch in the NUMBER of fields;
//! - this arm — reads the file's text and checks the **names** of the three sets, which
//!   the size does not see (a field can be added to both types and assigned from a foreign
//!   source: the count will match, but the value will be someone else's).
//!
//! Zero here reads as "the instrument broke", not as "there are no mismatches": each
//! set is checked for non-emptiness and for agreement with an independent count.

use std::collections::BTreeSet;

const METRICS_RS: &str = include_str!("../src/node/metrics.rs");

/// Names of the `pub` fields of the `header` struct in the source.
fn struct_field_names(src: &str, header: &str) -> BTreeSet<String> {
    let after = src
        .split_once(header)
        .unwrap_or_else(|| panic!("declaration of `{header}` not found in metrics.rs"))
        .1;
    let body = after
        .split_once("\n}\n")
        .expect("end of the struct declaration not found")
        .0;
    body.lines()
        .filter_map(|line| line.trim().strip_prefix("pub "))
        .filter_map(|rest| rest.split_once(':'))
        .map(|(name, _)| name.trim().to_string())
        .collect()
}

/// Pairs `(snapshot field, source field)` from the literal in `Metrics::snapshot`.
/// Whitespace is stripped entirely: rustfmt breaks long assignments over three
/// lines, and a line-by-line parse would undercount — exactly the failure that
/// "a false undercount rather than a false zero".
fn snapshot_assignments(src: &str) -> Vec<(String, String)> {
    let after = src
        .split_once("pub fn snapshot(&self) -> MetricsSnapshot {")
        .expect("body of `Metrics::snapshot` not found")
        .1;
    let body = after
        .split_once("\n    }\n")
        .expect("end of `Metrics::snapshot` not found")
        .0;
    let dense: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    dense
        .split(',')
        .filter_map(|item| {
            let item = item.rsplit('{').next().unwrap_or(item);
            let (lhs, rhs) = item.split_once(':')?;
            let source = rhs
                .strip_prefix("self.")?
                .strip_suffix(".load(Ordering::Relaxed)")?;
            Some((lhs.to_string(), source.to_string()))
        })
        .collect()
}

#[test]
fn metrics_and_snapshot_mirror_each_other_field_for_field() {
    let metrics = struct_field_names(METRICS_RS, "pub struct Metrics {");
    let snapshot = struct_field_names(METRICS_RS, "pub struct MetricsSnapshot {");
    let assignments = snapshot_assignments(METRICS_RS);

    // Execution proof: the instrument DID parse something. An empty set here
    // would mean "the template does not know the form", not "there are no fields".
    assert!(
        metrics.len() > 50,
        "only {} fields of Metrics were parsed — the template does not know the declaration's shape",
        metrics.len()
    );
    assert_eq!(
        assignments.len(),
        snapshot.len(),
        "assignments in snapshot() {} with {} fields in MetricsSnapshot",
        assignments.len(),
        snapshot.len()
    );

    let only_in_metrics: Vec<_> = metrics.difference(&snapshot).cloned().collect();
    let only_in_snapshot: Vec<_> = snapshot.difference(&metrics).cloned().collect();
    assert!(
        only_in_metrics.is_empty(),
        "fields present in Metrics and absent from MetricsSnapshot — they will not leave the process: {only_in_metrics:?}"
    );
    assert!(
        only_in_snapshot.is_empty(),
        "fields present in MetricsSnapshot and absent from Metrics: {only_in_snapshot:?}"
    );

    // The source of each assignment is the identically named field, not a neighbour.
    let mismatched: Vec<_> = assignments
        .iter()
        .filter(|(field, source)| field != source)
        .cloned()
        .collect();
    assert!(
        mismatched.is_empty(),
        "a snapshot field reads a FOREIGN counter: {mismatched:?}"
    );

    // And no counter is read twice (the second field would be left without
    // its own source, while the count would still match).
    let distinct: BTreeSet<_> = assignments.iter().map(|(f, _)| f.clone()).collect();
    assert_eq!(
        distinct.len(),
        assignments.len(),
        "snapshot() has a duplicated field name"
    );
    assert_eq!(
        distinct, snapshot,
        "the set of assigned fields ≠ the fields of MetricsSnapshot"
    );
}
