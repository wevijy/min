// SPDX-License-Identifier: Apache-2.0
use super::{ADDRESS_LEN_AT_MIGRATION_0021, TRANSIENT_ID_LEN_AT_MIGRATION_0026};

const SQL_0021: &str = include_str!("migrations/0021_address_width_cutover.sql");
const SQL_0026: &str = include_str!("migrations/0026_propagation_transient_id_cutover.sql");

/// All numbers from comparisons of the form `length(<column>) <op> <N>`.
fn width_literals(sql: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let mut rest = sql;
    while let Some(i) = rest.find("length(") {
        rest = &rest[i + "length(".len()..];
        let Some(close) = rest.find(')') else { break };
        let after = rest[close + 1..].trim_start();
        let cmp = after
            .strip_prefix("<>")
            .or_else(|| after.strip_prefix("!="))
            .or_else(|| after.strip_prefix('='));
        if let Some(tail) = cmp {
            let digits: String = tail
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(n) = digits.parse() {
                out.push(n);
            }
        }
    }
    out
}

/// First the instrument, then the measurement: a parser that finds NOTHING
/// would make both tests below forever green.
#[test]
fn the_parser_itself_finds_what_is_there_and_nothing_where_there_is_none() {
    assert_eq!(
        width_literals("DELETE FROM t WHERE length(a) <> 24 OR length(b) = 7;"),
        vec![24, 7]
    );
    assert!(width_literals("DELETE FROM t WHERE a IS NULL;").is_empty());
    // Comparison with a column rather than a number must not pass as a number.
    assert!(width_literals("WHERE length(a) <> length(b)").is_empty());
}

#[test]
fn address_cutover_sql_says_the_same_width_as_the_constant() {
    let found = width_literals(SQL_0021);
    assert!(
        found.len() >= 7,
        "the parser found {} literals in 0021 — the migration changed or the parse is broken",
        found.len()
    );
    for n in found {
        assert_eq!(
            n, ADDRESS_LEN_AT_MIGRATION_0021,
            "width literal in 0021 diverged from ADDRESS_LEN_AT_MIGRATION_0021"
        );
    }
}

#[test]
fn transient_id_cutover_sql_says_the_same_width_as_the_constant() {
    // 32 is the old width: rows with it are REWRITTEN by the migration; 16 is the new one,
    // everything else is deleted. No other numbers may appear there.
    const OLD_WIDTH: usize = 32;
    let found = width_literals(SQL_0026);
    assert!(!found.is_empty(), "no width literal found in 0026");
    assert!(
        found.contains(&TRANSIENT_ID_LEN_AT_MIGRATION_0026),
        "0026 lacks the literal of the new width {TRANSIENT_ID_LEN_AT_MIGRATION_0026}"
    );
    for n in found {
        assert!(
            n == OLD_WIDTH || n == TRANSIENT_ID_LEN_AT_MIGRATION_0026,
            "unexpected width literal {n} in 0026"
        );
    }
}
/// Migration versions whose width literals are checked against the constant by a NAMED
/// test above. The list is manual on purpose: extending it is exactly the action
/// that the sweep below forces on the author of a new migration.
const GUARDED_VERSIONS: &[i64] = &[21, 26];

/// `MIGRATION-WIDTH-GUARD-COVERS-TWO`: a sweep over ALL migrations.
///
/// The two tests above guard one pair each — and exactly their own. A new
/// cutover migration with a literal `length(x) = N` would be covered by neither
/// of them, yet it would read as covered: the guards exist in the file, the class has
/// a name, but they do not reach it. The sweep closes the CLASS
/// instead of two sites.
///
/// It deliberately does not check values: only the migration author knows the number.
/// It requires something else: that every migration with a width literal has
/// its OWN test, checking its literals against its
/// constant.
///
/// Today the sweep is green and finds exactly 21 and 26. It does not make it
/// a decoration: its work starts with the next such migration.
///
/// ⚠️ The parser also reads comments — in 0021 the eighth literal comes from a
/// line `-- ... (`length(...) <> 24`) ...`, not from SQL. For the sweep that is
/// exactly right: a comment that looks like a width check is also a reason to
/// give the migration a named test.
#[test]
fn every_migration_with_a_width_literal_has_a_guard_of_its_own() {
    let unguarded: Vec<i64> = super::MIGRATIONS
        .iter()
        .filter(|(_, sql)| !width_literals(sql).is_empty())
        .map(|(version, _)| *version)
        .filter(|version| !GUARDED_VERSIONS.contains(version))
        .collect();
    assert!(
        unguarded.is_empty(),
        "migrations {unguarded:?} introduce a width literal and are not covered by a named test: add a literal check against the *_AT_MIGRATION_* constant and list the version in GUARDED_VERSIONS"
    );
}

/// First the instrument, then the measurement — the same reason as the parser test.
/// A sweep that finds NO migration is forever green: it would be
/// green on a new cutover migration too. We check that it sees the two it
/// must see.
///
/// The assertion deliberately means "contains", not "equals": a third migration with
/// a width literal must turn the sweep above red, not this test —
/// otherwise both reds would say the same thing and could not be told apart.
#[test]
fn the_sweep_itself_finds_the_two_migrations_it_is_meant_to_find() {
    let with_literals: Vec<i64> = super::MIGRATIONS
        .iter()
        .filter(|(_, sql)| !width_literals(sql).is_empty())
        .map(|(version, _)| *version)
        .collect();
    for version in GUARDED_VERSIONS {
        assert!(
            with_literals.contains(version),
            "the survey found no width literals in migration {version} — parse broken or migration changed"
        );
    }
}
