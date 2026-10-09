#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `RESTORE-MARKER-BROADCASTS-MLS-EPOCH-IN-CLEAR` — instrument for `UNCONFIRMED`,
//! FLIPPED after the fix (wave 4, arm N, RESTORE-MARKER-UNLINKABLE).
//!
//! Arm C submitted this file labelled "wire not captured": a test on
//! `LinkRequest::to_bytes`, searching the frame for the marker bytes as is, without
//! knowledge of the layout (a passive observer). The `find` function and the general form
//! of the instrument are kept UNTOUCHED — only the assertions it
//! checks change, because the fix changed the wire format
//! (`min-packet/src/link.rs`: `RestoreMarker` now `{epoch, salt,
//! blinded}`, `RESTORE_MARKER_LEN` 24 → 40).
//!
//! **Before editing this file** (a quote from a real failure, branch not yet
//! committed; this fix's tree — arm N, `RESTORE-MARKER-UNLINKABLE`;
//! log `test_zone.log:1373-1400`):
//! ```text
//! test the_marker_is_readable_in_the_frame_without_any_key ... FAILED
//! test two_reconnects_of_the_same_pair_carry_the_same_twentyfour_bytes ... FAILED
//! thread 'the_marker_is_readable_in_the_frame_without_any_key' panicked at
//!   .../restore_marker_on_the_wire.rs:69:35:
//!   PREMISE REFUTED: the 24 marker bytes are not found in the frame — so
//!   something covers them
//! thread 'two_reconnects_of_the_same_pair_carry_the_same_twentyfour_bytes'
//!   panicked at .../restore_marker_on_the_wire.rs:126:34: marker in the first frame
//! test result: FAILED. 1 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out
//! ```
//! Not a regression of the fix: the old tests searched for the 24-byte
//! `epoch‖fingerprint` as one contiguous sequence — after the fix no such sequence
//! is in the frame by construction (16 bytes of `salt` now lie between `epoch` and
//! `blinded`, and `blinded ≠ fingerprint`).
//!
//! **Independent before/after pair for the correlator itself** (another instrument,
//! same premise): `link_restore_marker_unlinkable.rs::
//! restore_marker_wire_bytes_differ_across_reconnects` — before the fix
//! `MARKER_RECONNECTS=8 MARKER_COLLISIONS_WITH_FIRST=7` (7 of 7 repeat reconnects matched the
//! first byte-for-byte in the marker field, exit 101),
//! after — 0 of 7.
//!
//! Both outcomes were read BEFORE the rewrite:
//! · the 16 `fingerprint` bytes are not found in the frame ⇒ the fix removes the correlator
//!   (green);
//! · they are found ⇒ the fix did not work, despite a green `cargo check`
//!   (premise REFUTED, specifically for this instrument).
//!
//! The arm fixes nothing in code: the fix is already applied in `min-packet/src/
//! link.rs` and `min-node/src/link_initiator.rs`. Here the instrument's assertion is flipped
//! to the new wire format.

use min_identity::PrivateIdentity;
use min_node::link_initiator::build_restore_link_request;
use min_packet::link::{RestoreMarker, RESTORE_MARKER_LEN};
use min_ratchet::{Identity, Session, StateFingerprint};

/// Find a subsequence. A passive observer's instrument: it does NOT know
/// the frame layout and searches for the bytes as they are.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// How many times the needle occurs in the frame. Needed not for the asserts but as a
/// **sanity check of the locator**: the 8 bytes of a small epoch are seven zeros
/// and a byte, and such a sequence occurs in the frame more than once.
fn occurrences(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .filter(|w| *w == needle)
        .count()
}

/// The 40 marker bytes laid out exactly as `RestoreMarker::pack` lays them
/// (`pack` is private, so the layout is repeated here — deliberately:
/// the test must know the wire layout independently of the implementation, otherwise it
/// would verify the implementation against itself).
fn packed_marker(m: &RestoreMarker) -> Vec<u8> {
    let mut v = m.epoch.to_be_bytes().to_vec();
    v.extend_from_slice(&m.salt);
    v.extend_from_slice(&m.blinded);
    assert_eq!(v.len(), RESTORE_MARKER_LEN, "the marker layout diverged");
    v
}

/// Find the marker in the frame by **all 40 bytes**, not by a single open field.
///
/// ⚠️ A locator on the 8 epoch bytes (the first draft of the flip) is NOT a discriminator:
/// `find` returns the first occurrence, and `00 00 00 00 00 00 00 01` also
/// occurs in the frame outside the marker. On a locator miss both assertions of the
/// flipped tests become tautologies: `epoch_read == fp.epoch` holds by construction
/// of the needle, and "markers differ" is always true,
/// since random offsets hold ephemeral keys. Here the needle
/// contains `salt` (16 random bytes), so a hit is proven
/// by its contents, not by hope.
fn locate_marker(wire: &[u8], m: &RestoreMarker) -> usize {
    let needle = packed_marker(m);
    find(wire, &needle).expect(
        "the marker was not found in the frame at all — either the wire layout \
         diverged from the test, or the LR does not carry it",
    )
}

/// Real MLS state, not an invented fingerprint: the reconnect reads exactly
/// such a snapshot (`node.rs:8686` — `Session::from_snapshot(&row.blob)
/// .state_fingerprint()`).
fn real_fingerprint_twice() -> (StateFingerprint, StateFingerprint, Vec<u8>) {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_id = Identity::from_min_identity(&alice).expect("alice mls");
    let bob_id = Identity::from_min_identity(&bob).expect("bob mls");
    let bob_kp = bob_id.keypackage().expect("bob kp");
    let mut session = Session::create_group(alice_id).expect("create_group");
    session.add_member(&bob_kp).expect("add_member");
    let blob = session.snapshot().expect("snapshot");
    // Two reconnects in a row read ONE AND THE SAME snapshot from the store.
    let a = Session::from_snapshot(&blob)
        .expect("restore 1")
        .state_fingerprint();
    let b = Session::from_snapshot(&blob)
        .expect("restore 2")
        .state_fingerprint();
    (a, b, blob)
}

/// Point 4 of the fix scheme: `epoch` stays in the open ON PURPOSE (this is the
/// leading column of the `mls_state` index — the accepted leak of an "activity counter").
/// The half of the premise that was really a bug —
/// `fingerprint` was read as-is, without a key — is flipped: the raw 16 bytes
/// of the fingerprint are no longer in the frame; in their place `blinded =
/// SHA-256(fingerprint‖salt)[:16]`.
///
/// Both halves are asserted SEPARATELY on purpose: a single assert of the form
/// "the whole marker is not found" would turn green from the length change alone
/// (24→40), with no blinding at all — that would not prove the fingerprint is covered,
/// only that something changed in size.
#[test]
fn epoch_stays_in_clear_but_fingerprint_no_longer_does() {
    let (fp, _, _) = real_fingerprint_twice();
    let peer = PrivateIdentity::generate();
    let built = build_restore_link_request(
        [0x11; min_identity::ADDRESS_LEN],
        peer.public().to_bytes(),
        fp,
    );
    let wire = built.lr.to_bytes();

    let marker = built
        .lr
        .restore_marker
        .expect("restore-LR carries a marker");
    let at = locate_marker(&wire, &marker);
    let epoch_needle = fp.epoch.to_be_bytes();
    let epoch_read = u64::from_be_bytes(wire[at..at + 8].try_into().unwrap());
    println!(
        "MEASURE LR={} B; маркер найден на смещении {at} по всем \
         {RESTORE_MARKER_LEN} байтам; epoch читается без ключа = \
         {epoch_read} (истинный {}). Справка о локаторе: 8 байт epoch'а \
         встречаются в ЭТОМ кадре {} раз — уникальность здесь случайная, \
         не гарантированная (см. epoch_needle_uniqueness_is_not_guaranteed)",
        wire.len(),
        fp.epoch,
        occurrences(&wire, &epoch_needle)
    );
    assert_eq!(
        epoch_read, fp.epoch,
        "the epoch is read from the frame as an ordinary number — as intended"
    );

    let fingerprint_at = find(&wire, &fp.fingerprint);
    println!(
        "MEASURE сырой fingerprint в кадре найден: {}",
        fingerprint_at.is_some()
    );
    assert!(
        fingerprint_at.is_none(),
        "FIX NOT CONFIRMED: the raw 16 bytes of the fingerprint still lie \
         in the frame as they are, at offset {fingerprint_at:?}"
    );
}

/// Correlator removed: the same pair, the same MLS snapshot, two reconnects in a row —
/// all `RESTORE_MARKER_LEN` (40) marker bytes are now DIFFERENT, because
/// `salt` is fresh on every call and `blinded` depends on it.
///
/// The ephemerality control (`differing > 32`, as in the unflipped version) is
/// kept: it ensures the arm measures the marker on a background of changed
/// ephemeral keys, not two frames that accidentally match.
/// (the two frames are compared as a whole).
#[test]
fn two_reconnects_of_the_same_pair_no_longer_share_marker_bytes() {
    let (fp_a, fp_b, _blob) = real_fingerprint_twice();
    assert_eq!(
        fp_a, fp_b,
        "proof of execution: the reconnect really reads the same value"
    );

    let peer = PrivateIdentity::generate();
    let lr1 = build_restore_link_request(
        [0x11; min_identity::ADDRESS_LEN],
        peer.public().to_bytes(),
        fp_a,
    )
    .lr;
    let lr2 = build_restore_link_request(
        [0x11; min_identity::ADDRESS_LEN],
        peer.public().to_bytes(),
        fp_b,
    )
    .lr;
    let m1 = lr1
        .restore_marker
        .expect("the first restore-LR carries a marker");
    let m2 = lr2
        .restore_marker
        .expect("the second restore-LR carries a marker");
    let w1 = lr1.to_bytes();
    let w2 = lr2.to_bytes();

    // Locator — over all 40 marker bytes, taken from the structure of the
    // built LR itself. Searching by the open `epoch` alone is impossible: a locator miss
    // sends the read to ephemeral keys, which ALWAYS differ, and the test would turn green on
    // unfixed code.
    let at1 = locate_marker(&w1, &m1);
    let at2 = locate_marker(&w2, &m2);

    let marker1 = &w1[at1..at1 + RESTORE_MARKER_LEN];
    let marker2 = &w2[at2..at2 + RESTORE_MARKER_LEN];

    // Count the difference strictly OUTSIDE the marker: otherwise the number includes the
    // marker itself and exceeds the denominator, as was printed before the rewrite
    // ("95 of 94").
    let outside = |i: usize| !(at1..at1 + RESTORE_MARKER_LEN).contains(&i);
    let differing = w1
        .iter()
        .zip(w2.iter())
        .enumerate()
        .filter(|(i, (a, b))| outside(*i) && a != b)
        .count();
    println!(
        "MEASURE кадр={} B; маркер на {at1}/{at2}; различающихся байт вне \
         маркера = {differing} из {}",
        w1.len(),
        w1.len() - RESTORE_MARKER_LEN
    );
    assert_eq!(
        at1, at2,
        "the epoch sits at the same offset — as intended (item 4 of the scheme)"
    );
    assert_ne!(
        marker1, marker2,
        "FIX NOT CONFIRMED: {RESTORE_MARKER_LEN} bytes of the marker matched between \
         reconnects — the correlator is alive"
    );
    assert!(
        differing > 32,
        "proof of execution: the ephemeral keys really changed — \
         {differing} bytes differ"
    );
}

/// **Instrument for the claim "a locator by the 8 bytes of epoch is unreliable".**
///
/// A claim about code behaviour derived by reasoning must name
/// the instrument — here it is. We build N frames and count how many of them have the `epoch`
/// needle occurring more than once. Both outcomes are read in advance:
/// · a fraction > 0 ⇒ the naive locator misses on live data, and switching to
///   search by all 40 bytes is mandatory;
/// · a fraction = 0 ⇒ at epoch = 1 and the current frame length no collisions
///   occur, i.e. the danger is so far theoretical. The locator on the marker
///   stays anyway — it does not rely on luck — but claiming
///   "the naive one does not work" after such a measurement is not allowed.
///
/// The limit I name at once: the measurement was made on ONE epoch value (what a
/// freshly created MLS group yields). A large epoch has fewer leading zeros, and the
/// probability of collision only drops; the small epoch is exactly the dangerous one, and
/// that is what is measured here.
///
/// **Measurement result (2026-09-01): 0 of 512 frames, maximum occurrences 1.**
/// So the original prediction "the naive locator misses" was NOT confirmed on this
/// scene: at epoch = 1 and a 134 B frame no collisions occur. The prediction was reasoning;
/// the measurement retired it — and it is recorded here, not discarded, because otherwise the
/// next arm would repeat the
/// reasoning with the same outcome.
///
/// The locator on all 40 bytes remains anyway, and its reason is now
/// different, not probabilistic: it **proves the hit by content** (the needle holds the
/// 16 random `salt` bytes of the structure itself), whereas the locator on the epoch needle
/// makes the assertion `epoch_read == fp.epoch` a tautology — it reads exactly the bytes
/// it searched by, at any found offset.
#[test]
fn epoch_needle_uniqueness_is_not_guaranteed() {
    let (fp, _, _) = real_fingerprint_twice();
    let needle = fp.epoch.to_be_bytes();

    const FRAMES: usize = 512;
    let mut non_unique = 0usize;
    let mut max_seen = 0usize;
    for _ in 0..FRAMES {
        let peer = PrivateIdentity::generate();
        let wire = build_restore_link_request(
            [0x11; min_identity::ADDRESS_LEN],
            peer.public().to_bytes(),
            fp,
        )
        .lr
        .to_bytes();
        let n = occurrences(&wire, &needle);
        max_seen = max_seen.max(n);
        if n != 1 {
            non_unique += 1;
        }
    }
    println!(
        "MEASURE epoch={} ; кадров рассмотрено {FRAMES}; с неединственным \
         вхождением иглы = {non_unique}; максимум вхождений в одном кадре = \
         {max_seen}",
        fp.epoch
    );
    assert!(
        max_seen >= 1,
        "proof of execution: the needle must be found at least once — \
         otherwise the instrument measures the wrong thing"
    );
}

/// A control without which the earlier arms would mean nothing: an ordinary LR
/// of the same pair carries no such repeating piece. Untouched: re-run separately
/// (`--nocapture`) and confirmed by the number — `longest_shared = 27`
/// bytes for LR=94 B, with margin below `RESTORE_MARKER_LEN` (40) and above the
/// lower threshold (17); the `< 40` threshold is not tied to the new marker length by
/// chance — the match with `RESTORE_MARKER_LEN` in arm C's original code was a
/// coincidence, not a dependency.
#[test]
fn a_vanilla_link_request_carries_no_such_repeating_run() {
    use min_node::link_initiator::build_direct_link_request;
    let peer = PrivateIdentity::generate();
    let w1 = build_direct_link_request([0x11; min_identity::ADDRESS_LEN], peer.public().to_bytes())
        .lr
        .to_bytes();
    let w2 = build_direct_link_request([0x11; min_identity::ADDRESS_LEN], peer.public().to_bytes())
        .lr
        .to_bytes();

    // The longest shared chunk that would repeat between two vanilla LRs.
    // The header and destination address are shared by construction — we look for them
    // as a positive control of the instrument's working order.
    let mut longest_shared = 0usize;
    let mut run = 0usize;
    for (a, b) in w1.iter().zip(w2.iter()) {
        if a == b {
            run += 1;
            longest_shared = longest_shared.max(run);
        } else {
            run = 0;
        }
    }
    println!(
        "MEASURE vanilla LR={} B; самый длинный совпадающий прогон = \
         {longest_shared} байт (заголовок+dest_hash)",
        w1.len()
    );
    assert!(
        longest_shared >= 17,
        "positive control: the header and the address must match — the instrument is alive"
    );
    assert!(
        longest_shared < 40,
        "a vanilla LR has ephemeral keys after the common header, not a \
         stable correlator — {longest_shared} bytes"
    );
}
