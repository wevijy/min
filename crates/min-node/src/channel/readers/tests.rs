// SPDX-License-Identifier: Apache-2.0
use super::*;

const CHANNEL: [u8; ADDRESS_LEN] = [1; ADDRESS_LEN];

/// Tokens of `count` fixed readers: the estimates below are exact numbers,
/// not draws.
fn tokens(count: usize, week: u32) -> Vec<Token> {
    (0..count as u64)
        .map(|reader| {
            let mut secret = [0; 32];
            secret[..8].copy_from_slice(&reader.to_be_bytes());
            week_token(&secret, &CHANNEL, week)
        })
        .collect()
}

fn sketch_of<'a>(week: u32, tokens: impl IntoIterator<Item = &'a Token>) -> Sketch {
    let mut sketch = Sketch::new(week);
    for token in tokens {
        sketch.insert(token);
    }
    sketch
}

#[test]
fn a_token_is_the_same_within_a_week_and_unlinked_across() {
    let me = PrivateIdentity::generate();
    let secret = reader_secret(&me);
    let token = week_token(&secret, &CHANNEL, 7);
    assert_eq!(token, week_token(&reader_secret(&me), &CHANNEL, 7));
    assert_ne!(token, week_token(&secret, &CHANNEL, 8));
    assert_ne!(token, week_token(&secret, &[2; ADDRESS_LEN], 7));
    let other = reader_secret(&PrivateIdentity::generate());
    assert_ne!(token, week_token(&other, &CHANNEL, 7));
}

#[test]
fn the_week_turns_every_seven_days() {
    assert_eq!(week_of(0), 0);
    assert_eq!(week_of(WEEK_SECS - 1), 0);
    assert_eq!(week_of(WEEK_SECS), 1);
}

#[test]
fn a_repeated_token_is_counted_once() {
    let all = tokens(40, 1);
    let once = sketch_of(1, &all);
    let twice = sketch_of(1, all.iter().chain(&all));
    assert_eq!(once, twice);
    assert_eq!(once.estimate(), 40);
}

#[test]
fn the_estimate_stays_within_its_error() {
    for count in [1, 50, 1_000, 20_000] {
        let estimate = sketch_of(1, &tokens(count, 1)).estimate() as f64;
        let error = (estimate - count as f64).abs() / count as f64;
        assert!(error < 0.08, "{count} readers estimated as {estimate}");
    }
    assert_eq!(Sketch::new(1).estimate(), 0);
}

#[test]
fn merging_counts_shared_readers_once_in_any_order() {
    let all = tokens(300, 1);
    let left = sketch_of(1, &all[..200]);
    let right = sketch_of(1, &all[100..]);
    let mut lr = left.clone();
    lr.merge(&right);
    let mut rl = right.clone();
    rl.merge(&left);
    assert_eq!(lr, rl);
    assert_eq!(lr, sketch_of(1, &all));
    let mut again = lr.clone();
    again.merge(&right);
    assert_eq!(again, lr);
}

#[test]
fn a_sketch_of_another_week_is_not_mixed_in() {
    let old = sketch_of(1, &tokens(10, 1));
    let new = sketch_of(2, &tokens(3, 2));
    let mut merged = old.clone();
    merged.merge(&new);
    assert_eq!(merged, new);
    merged.merge(&old);
    assert_eq!(merged, new);
}

#[test]
fn a_sketch_round_trips_and_a_bad_one_never_panics() {
    let sketch = sketch_of(9, &tokens(25, 9));
    let bytes = sketch.encode();
    assert_eq!(bytes.len(), SKETCH_LEN);
    assert_eq!(Sketch::decode(&bytes), Some(sketch));
    assert_eq!(Sketch::decode(&bytes[..SKETCH_LEN - 1]), None);
    let mut rank = bytes.clone();
    rank[SKETCH_LEN - 1] = MAX_RANK + 1;
    assert_eq!(Sketch::decode(&rank), None);
    let mut magic = bytes;
    magic[0] ^= 1;
    assert_eq!(Sketch::decode(&magic), None);
    for len in 0..64 {
        let _ = Sketch::decode(&vec![0xff; len]);
    }
}

#[test]
fn a_repeated_token_reports_no_change() {
    let token = tokens(1, 7)[0];
    let mut sketch = Sketch::new(7);
    assert!(sketch.insert(&token), "a new reader changes the sketch");
    let before = sketch.clone();
    assert!(!sketch.insert(&token), "the same reader again does not");
    assert_eq!(sketch, before);
}
