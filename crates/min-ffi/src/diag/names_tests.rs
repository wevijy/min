// SPDX-License-Identifier: Apache-2.0
//! Pair reports: two phones, one node, one name under a shared code.

use std::path::PathBuf;

use super::names::{Names, MAX_NAMES, NAMES};
use super::{now_ms, Diag};

const CODE: [u8; 16] = [3; 16];
const NODE: &str = "60ecd3acddb03d0a7529fab32b972641d28d1f80eb118308";
/// A node the asker knows too, which is neither side of the pair.
const THIRD: &str = "7c1f0e5a9b3d2c4e6f8a0b1c2d3e4f5a6b7c8d9e0f1a2b3c";
/// A Link with [`NODE`], and one with [`THIRD`].
const LINK: &str = "eed5cc3e0a5c47b423d4979ac7378171";
const LINK_THIRD: &str = "4a9e2b7c1d0f3e5a8b6c9d2e0f1a3b5c";

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        Self(std::env::temp_dir().join(format!(
            "min-diag-names-{tag}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        )))
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

fn diag() -> &'static Diag {
    Box::leak(Box::new(Diag::new()))
}

/// The node's line binding `link` to `peer` (TASK-497), through the layer.
fn bind(d: &'static Diag, link: &str, peer: &str) {
    use tracing_subscriber::layer::SubscriberExt;
    let subscriber = tracing_subscriber::registry().with(d.layer());
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(
            target: min_node::DIAG_PAIR_LINK_TARGET,
            link_id = %link,
            peer = %peer,
            "Link bound to the peer its upgrade proved"
        );
    });
}

/// The last word of each `min_test` line.
fn names(text: &str) -> Vec<String> {
    text.lines()
        .filter(|l| l.contains("min_test"))
        .map(|l| l.rsplit(' ').next().unwrap().to_string())
        .collect()
}

/// One phone's journal naming [`NODE`], and its plain and paired exports.
fn phone(tag: &str, secret: [u8; 32], code: &[u8]) -> (String, String) {
    let dir = Dir::new(tag);
    let d = diag();
    d.start(&dir.0, secret, now_ms()).unwrap();
    d.note('I', "min_test", &format!("link to {NODE}"));
    let plain = d.export(&dir.0).unwrap();
    let paired = d.export_paired(&dir.0, code, NODE).unwrap();
    d.stop();
    (plain, paired)
}

#[test]
fn two_phones_name_one_node_alike_only_under_the_shared_code() {
    let (alice, alice_paired) = phone("alice", [1; 32], &CODE);
    let (bob, bob_paired) = phone("bob", [2; 32], &CODE);
    let (_, bob_other_code) = phone("bob2", [2; 32], &[4; 16]);
    let (a, b) = (names(&alice)[0].clone(), names(&bob)[0].clone());
    assert!(a.starts_with('@') && b.starts_with('@'), "{a} {b}");
    assert_ne!(a, b, "control: unpaired, the two phones disagree");

    let (pa, pb) = (
        names(&alice_paired)[0].clone(),
        names(&bob_paired)[0].clone(),
    );
    assert!(pa.starts_with('#') && pa.len() == 9, "{pa}");
    assert_eq!(pa, pb, "one code, one name");
    assert_ne!(pa, names(&bob_other_code)[0], "another code, another name");
    for text in [&alice, &alice_paired, &bob, &bob_paired] {
        assert!(!text.contains(NODE), "{text}");
    }
}

#[test]
fn the_table_survives_a_restart_and_goes_with_clear() {
    let dir = Dir::new("restart");
    let d = diag();
    let secret = [5; 32];
    d.start(&dir.0, secret, now_ms()).unwrap();
    bind(d, LINK, NODE);
    d.note('I', "min_test", &format!("before {NODE}"));
    d.note('I', "min_test", &format!("over {LINK}"));
    d.stop();
    assert!(dir.0.join(NAMES).exists());

    d.start(&dir.0, secret, now_ms()).unwrap();
    let paired = d.export_paired(&dir.0, &CODE, NODE).unwrap();
    assert_eq!(names(&paired).len(), 2, "{paired}");
    assert!(
        names(&paired).iter().all(|n| n.starts_with('#')),
        "the peer and the Link bound to it, after a restart: {paired}"
    );
    let file = std::fs::read(dir.0.join(NAMES)).unwrap();
    assert!(
        !file.windows(NODE.len()).any(|w| w == NODE.as_bytes()),
        "the table is sealed on disk"
    );

    d.clear(&dir.0).unwrap();
    assert!(!dir.0.join(NAMES).exists());
}

#[test]
fn a_table_under_another_secret_is_not_read() {
    let dir = Dir::new("secret");
    let d = diag();
    d.start(&dir.0, [6; 32], now_ms()).unwrap();
    d.note('I', "min_test", &format!("old {NODE}"));
    d.stop();
    d.start(&dir.0, [7; 32], now_ms()).unwrap();
    let paired = d.export_paired(&dir.0, &CODE, NODE).unwrap();
    d.stop();
    assert!(
        names(&paired)[0].starts_with('@'),
        "a name the table cannot open stays private: {paired}"
    );
}

#[test]
fn the_table_stops_growing_at_its_cap() {
    let dir = Dir::new("cap");
    let names = Names::load(&dir.0, &[9; 32], |v| v.to_string());
    for i in 0..MAX_NAMES {
        assert!(names.note(&format!("@{i:08x}"), "v", &[9; 32]).is_some());
    }
    assert_eq!(names.note("@ffffffff", "v", &[9; 32]), None);
    assert_eq!(names.len(), MAX_NAMES);
    for i in 0..MAX_NAMES {
        assert!(names.bind(&format!("{i:032x}"), NODE, &[9; 32]).is_some());
    }
    assert_eq!(names.bind(LINK, NODE, &[9; 32]), None, "bindings stop too");
}

#[test]
fn text_that_only_looks_like_a_pseudonym_is_left_alone() {
    let dir = Dir::new("lookalike");
    let d = diag();
    d.start(&dir.0, [8; 32], now_ms()).unwrap();
    d.note('I', "min_test", "mail me @home or @");
    let paired = d.export_paired(&dir.0, &CODE, NODE).unwrap();
    d.stop();
    assert!(paired.contains("mail me @home or @"), "{paired}");
}

/// TASK-497: the asker holds the code and knows many addresses; a third
/// party named under the code would be found by trying them. Only the asker
/// and the Links bound to it are renamed; the rest stays `@`. Control: the
/// same journal paired with the third party as the asker does name it `#`,
/// and that name is not in the report.
#[test]
fn paired_names_are_not_testable_by_the_code_holder() {
    let dir = Dir::new("testable");
    let d = diag();
    d.start(&dir.0, [10; 32], now_ms()).unwrap();
    bind(d, LINK, NODE);
    bind(d, LINK_THIRD, THIRD);
    for value in [NODE, LINK, THIRD, LINK_THIRD] {
        d.note('I', "min_test", &format!("saw {value}"));
    }
    let paired = d.export_paired(&dir.0, &CODE, NODE).unwrap();
    let as_if_third = d.export_paired(&dir.0, &CODE, THIRD).unwrap();
    d.stop();

    let got = names(&paired);
    assert_eq!(got.len(), 4, "{paired}");
    assert!(
        got[0].starts_with('#') && got[1].starts_with('#'),
        "the asker and its Link are paired: {paired}"
    );
    assert!(
        got[2].starts_with('@') && got[3].starts_with('@'),
        "a third party and its Link stay private: {paired}"
    );
    let third = names(&as_if_third);
    assert!(
        third[2].starts_with('#') && third[3].starts_with('#'),
        "control"
    );
    assert!(
        !paired.contains(&third[2]) && !paired.contains(&third[3]),
        "the code holder cannot find the third party: {paired}"
    );
}

/// TASK-497: each phone binds the common Link to the other; paired under one
/// code, the two reports name the Link alike.
#[test]
fn two_phones_name_their_link_alike() {
    const ALICE: &str = THIRD;
    let report = |tag: &str, secret: [u8; 32], peer: &str| {
        let dir = Dir::new(tag);
        let d = diag();
        d.start(&dir.0, secret, now_ms()).unwrap();
        bind(d, LINK, peer);
        d.note('I', "min_test", &format!("over {LINK}"));
        let paired = d.export_paired(&dir.0, &CODE, peer).unwrap();
        d.stop();
        names(&paired)[0].clone()
    };
    let at_alice = report("alice-link", [11; 32], NODE);
    let at_bob = report("bob-link", [12; 32], ALICE);
    assert!(at_alice.starts_with('#'), "{at_alice}");
    assert_eq!(at_alice, at_bob, "one Link, one name");
}
