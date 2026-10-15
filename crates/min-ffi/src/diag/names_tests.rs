// SPDX-License-Identifier: Apache-2.0
//! Pair reports: two phones, one node, one name under a shared code.

use std::path::PathBuf;

use super::names::{Names, MAX_NAMES, NAMES};
use super::{now_ms, Diag};

const CODE: [u8; 16] = [3; 16];
const NODE: &str = "60ecd3acddb03d0a7529fab32b972641d28d1f80eb118308";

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
    let paired = d.export_paired(&dir.0, code).unwrap();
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
    d.note('I', "min_test", &format!("before {NODE}"));
    d.stop();
    assert!(dir.0.join(NAMES).exists());

    d.start(&dir.0, secret, now_ms()).unwrap();
    let paired = d.export_paired(&dir.0, &CODE).unwrap();
    assert_eq!(names(&paired).len(), 1, "{paired}");
    assert!(names(&paired)[0].starts_with('#'), "{paired}");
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
    let paired = d.export_paired(&dir.0, &CODE).unwrap();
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
}

#[test]
fn text_that_only_looks_like_a_pseudonym_is_left_alone() {
    let dir = Dir::new("lookalike");
    let d = diag();
    d.start(&dir.0, [8; 32], now_ms()).unwrap();
    d.note('I', "min_test", "mail me @home or @");
    let paired = d.export_paired(&dir.0, &CODE).unwrap();
    d.stop();
    assert!(paired.contains("mail me @home or @"), "{paired}");
}
