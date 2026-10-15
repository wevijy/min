// SPDX-License-Identifier: Apache-2.0
//! The journal on disk: order, size cap, age cap, clearing.

use std::path::PathBuf;

use super::journal::{CURRENT, KEEP_MS, PREVIOUS, SEGMENT_MAX_AGE_MS, SEGMENT_MAX_BYTES};
use super::{now_ms, Diag};

const SECRET: [u8; 32] = [7; 32];

/// A scratch directory removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "min-diag-{tag}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        Self(p)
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

/// Offsets of the lines of `text`.
fn offsets(text: &str) -> Vec<u64> {
    text.lines()
        .map(|l| l.split(' ').next().unwrap().parse().unwrap())
        .collect()
}

#[test]
fn export_holds_every_line_in_order() {
    let dir = Dir::new("order");
    let d = diag();
    d.start(&dir.0, SECRET, now_ms()).unwrap();
    for i in 0..5 {
        d.note('I', "min_test", &format!("step {i}"));
    }
    let text = d.export(&dir.0).unwrap();
    d.stop();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 6, "{text}");
    assert!(lines[0].contains("min_diag: journal started"), "{text}");
    for (i, line) in lines[1..].iter().enumerate() {
        assert!(line.ends_with(&format!("min_test: step {i}")), "{line}");
    }
}

#[test]
fn the_journal_keeps_two_segments_of_at_most_a_mebibyte() {
    let dir = Dir::new("size");
    let d = diag();
    d.start(&dir.0, SECRET, now_ms()).unwrap();
    let filler = "y".repeat(200);
    // Three segments' worth: the first must be gone.
    let lines = 3 * SEGMENT_MAX_BYTES as usize / filler.len();
    for i in 0..lines {
        d.note('I', "min_test", &format!("{i} {filler}"));
        if i % 1000 == 0 {
            // Keep the queue from overflowing: this test is about segments.
            d.export(&dir.0).unwrap();
        }
    }
    let text = d.export(&dir.0).unwrap();
    d.stop();
    for name in [CURRENT, PREVIOUS] {
        let len = std::fs::metadata(dir.0.join(name)).unwrap().len();
        assert!(len <= SEGMENT_MAX_BYTES, "{name}: {len} B");
    }
    assert!(
        text.len() as u64 > SEGMENT_MAX_BYTES,
        "{} B kept",
        text.len()
    );
    assert!(
        !text.contains("min_test: 0 "),
        "the oldest segment was deleted"
    );
    assert!(text.contains(&format!("min_test: {} ", lines - 1)));
}

#[test]
fn a_segment_older_than_its_span_is_closed_and_one_past_the_week_deleted() {
    let dir = Dir::new("age");
    let d = diag();
    let now = now_ms();
    d.start(&dir.0, SECRET, now).unwrap();
    d.note('I', "min_test", "day zero");
    d.stop();

    // The app comes back half a week later: the first line closes the segment.
    d.start(&dir.0, SECRET, now - SEGMENT_MAX_AGE_MS).unwrap();
    d.note('I', "min_test", "half a week");
    let text = d.export(&dir.0).unwrap();
    d.stop();
    assert!(dir.0.join(PREVIOUS).exists(), "segment closed by age");
    assert!(
        text.contains("day zero") && text.contains("half a week"),
        "{text}"
    );

    // A week after the current segment began: it is deleted, not kept.
    d.start(&dir.0, SECRET, now - SEGMENT_MAX_AGE_MS - KEEP_MS)
        .unwrap();
    d.note('I', "min_test", "a week later");
    let text = d.export(&dir.0).unwrap();
    d.stop();
    assert!(!text.contains("half a week"), "{text}");
    assert!(text.contains("a week later"), "{text}");
    let span = offsets(&text);
    assert!(span.iter().max().unwrap() - span.iter().min().unwrap() < KEEP_MS);
}

#[test]
fn clear_leaves_nothing() {
    let dir = Dir::new("clear");
    let d = diag();
    d.start(&dir.0, SECRET, now_ms()).unwrap();
    d.note('I', "min_test", "before the report");
    d.clear(&dir.0).unwrap();
    assert_eq!(d.export(&dir.0).unwrap(), "");
    d.note('I', "min_test", "after clear, while stopped");
    assert_eq!(d.export(&dir.0).unwrap(), "");
}

#[test]
fn a_pseudonym_depends_on_the_secret() {
    let dir = Dir::new("secret");
    let d = diag();
    let id = "00112233445566778899aabbccddeeff";
    d.start(&dir.0, SECRET, now_ms()).unwrap();
    d.note('I', "min_test", id);
    d.note('I', "min_test", id);
    let first = d.export(&dir.0).unwrap();
    d.clear(&dir.0).unwrap();
    d.start(&dir.0, [8; 32], now_ms()).unwrap();
    d.note('I', "min_test", id);
    let second = d.export(&dir.0).unwrap();
    d.stop();
    let names = |text: &str| -> Vec<String> {
        text.lines()
            .filter(|l| l.contains("min_test"))
            .map(|l| l.rsplit(' ').next().unwrap().to_string())
            .collect()
    };
    let (a, b) = (names(&first), names(&second));
    assert_eq!(a.len(), 2);
    assert_eq!(a[0], a[1], "one value, one pseudonym within a journal");
    assert!(a[0].starts_with('@') && a[0].len() == 9, "{}", a[0]);
    assert_ne!(a[0], b[0], "a new secret, a new pseudonym");
    assert!(!first.contains(id) && !second.contains(id));
}
