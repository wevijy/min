// SPDX-License-Identifier: Apache-2.0
use super::*;

const MIB: u64 = 1 << 20;

#[test]
fn transport_for_covers_every_kind_at_and_past_the_inline_cap() {
    use AttachKind::*;
    use Transport::*;
    let table = [
        (Image, 0, Inline),
        (Image, INLINE_MAX_BYTES, Inline),
        (Image, INLINE_MAX_BYTES + 1, TooLarge),
        (Voice, 0, Inline),
        (Voice, INLINE_MAX_BYTES, Inline),
        (Voice, INLINE_MAX_BYTES + 1, TooLarge),
        (File, 0, Reference),
        (File, 1, Reference),
        (File, INLINE_MAX_BYTES, Reference),
        (File, DEFAULT_MAX_FILE_BYTES, Reference),
        (File, u64::MAX, Reference),
    ];
    for (kind, size, want) in table {
        assert_eq!(transport_for(kind, size), want, "{kind:?} {size}");
    }
    assert_eq!(table.len(), 11, "execution note: the table ran whole");
}

/// The inline cap is the receiver's parse cap: an inline attachment one
/// byte longer would arrive as a dropped attachment.
#[test]
fn the_inline_cap_is_what_a_receiver_returns() {
    let alice = min_identity::PrivateIdentity::generate();
    let mut seen = Vec::new();
    for size in [INLINE_MAX_BYTES, INLINE_MAX_BYTES + 1] {
        let note = ("v.m4a".to_string(), vec![0u8; size as usize]);
        let wire = min_lxmf::build_with_attach(
            &alice,
            [0; min_lxmf::DESTINATION_LEN],
            1.0,
            b"",
            None,
            None,
            None,
            min_lxmf::Attach::Voice(&note),
        );
        let parsed = min_lxmf::parse(&wire).unwrap();
        seen.push((
            transport_for(AttachKind::Voice, size),
            parsed.files.len(),
            parsed.attachments_dropped,
        ));
    }
    assert_eq!(
        seen,
        [(Transport::Inline, 1, 0), (Transport::TooLarge, 0, 1)]
    );
}

#[test]
fn defaults_are_the_planned_ones() {
    let limits = FileLimits::default();
    assert_eq!(limits.max_send_bytes, 1 << 30);
    assert_eq!(limits.max_download_bytes, 1 << 30);
    assert_eq!(limits.auto_download_bytes, 16 * MIB);
    assert_eq!(limits.slow_eta_secs, 1800);
    assert_eq!(limits.keep_files_secs, 0, "forever");
    assert_eq!(limits.sender_hold_secs, 30 * 24 * 3600);
}

#[test]
fn storage_cutoffs_follow_the_settings() {
    let now = 1_800_000_000_000;
    let limits = FileLimits {
        keep_files_secs: 0,
        sender_hold_secs: 10,
        ..FileLimits::default()
    };
    assert_eq!(limits.keep_cutoff_ms(now), None, "kept forever");
    assert_eq!(limits.hold_cutoff_ms(now), now - 10_000);
    let week = FileLimits {
        keep_files_secs: 7 * 24 * 3600,
        sender_hold_secs: u64::MAX,
        ..FileLimits::default()
    };
    assert_eq!(week.keep_cutoff_ms(now), Some(now - 7 * 24 * 3_600_000));
    assert!(week.hold_cutoff_ms(now) < 0, "a hold before any message");
}

#[test]
fn send_is_refused_only_past_the_senders_own_limit() {
    let limits = FileLimits {
        max_send_bytes: 10 * MIB,
        max_download_bytes: 0,
        auto_download_bytes: 0,
        slow_eta_secs: 0,
        ..FileLimits::default()
    };
    let send = |size| file_policy(FileQuery::Send { size }, &limits);
    assert_eq!(send(0), FileDecision::Allow);
    assert_eq!(send(10 * MIB), FileDecision::Allow);
    assert_eq!(send(10 * MIB + 1), FileDecision::Refuse);
}

fn download(
    size: u64,
    remaining: u64,
    rate: Option<u64>,
    tapped: bool,
    slow_accepted: bool,
) -> FileQuery {
    FileQuery::Download {
        size,
        remaining,
        rate_bytes_per_sec: rate,
        tapped,
        slow_accepted,
    }
}

/// The whole receive table: every row names one branch, and each branch has
/// its boundary on both sides.
#[test]
fn download_table() {
    use FileDecision::*;
    let limits = FileLimits {
        max_send_bytes: 0,
        max_download_bytes: 100 * MIB,
        auto_download_bytes: 10 * MIB,
        slow_eta_secs: 60,
        ..FileLimits::default()
    };
    let table = [
        // Over this device's limit: refused, tap or not.
        (
            "over max",
            download(100 * MIB + 1, 100 * MIB + 1, None, true, true),
            Refuse,
        ),
        (
            "at max, tapped",
            download(100 * MIB, 100 * MIB, None, true, false),
            Allow,
        ),
        // The auto-download threshold.
        (
            "at threshold, no tap",
            download(10 * MIB, 10 * MIB, None, false, false),
            Allow,
        ),
        (
            "past threshold, no tap",
            download(10 * MIB + 1, 10 * MIB + 1, None, false, false),
            AskToDownload,
        ),
        (
            "past threshold, tapped",
            download(10 * MIB + 1, 10 * MIB + 1, None, true, false),
            Allow,
        ),
        // The ETA bound, at a measured 1 MiB/s: 60 s fit, 61 s ask.
        (
            "eta at bound",
            download(80 * MIB, 60 * MIB, Some(MIB), true, false),
            Allow,
        ),
        (
            "eta past bound",
            download(80 * MIB, 61 * MIB, Some(MIB), true, false),
            AskSlow { eta_secs: 61 },
        ),
        (
            "eta past bound, accepted",
            download(80 * MIB, 61 * MIB, Some(MIB), true, true),
            Allow,
        ),
        (
            "eta rounds up",
            download(80 * MIB, 60 * MIB + 1, Some(MIB), true, false),
            AskSlow { eta_secs: 61 },
        ),
        // A small file that turns out slow asks too.
        (
            "small but slow",
            download(MIB, MIB, Some(1024), false, false),
            AskSlow { eta_secs: 1024 },
        ),
        // A rate of zero.
        (
            "stalled",
            download(MIB, MIB, Some(0), false, false),
            AskSlow { eta_secs: u64::MAX },
        ),
        (
            "stalled, accepted",
            download(MIB, MIB, Some(0), false, true),
            Allow,
        ),
        // `remaining` past `size` is held to `size`.
        (
            "remaining clamped",
            download(MIB, 100 * MIB, Some(MIB / 30), false, false),
            Allow,
        ),
        // Nothing left.
        ("done", download(MIB, 0, Some(1), false, false), Allow),
    ];
    for (row, query, want) in table {
        assert_eq!(file_policy(query, &limits), want, "{row}");
    }
    assert_eq!(table.len(), 14, "execution note: the table ran whole");
}

/// The path changes mid-download (plan §4): the rate drops after segment k
/// and the next check asks; the user's "continue" holds through the rest.
#[test]
fn a_rate_that_drops_mid_download_asks_again() {
    let limits = FileLimits::default();
    let size = 512 * MIB;
    let segment = MIB - 1;
    let mut remaining = size;
    let mut answers = Vec::new();
    let mut slow_accepted = false;
    for k in 0..40u64 {
        let rate = if k < 20 { 10 * MIB } else { 64 * 1024 };
        let answer = file_policy(
            download(size, remaining, Some(rate), true, slow_accepted),
            &limits,
        );
        if let FileDecision::AskSlow { .. } = answer {
            slow_accepted = true;
        }
        answers.push(answer);
        remaining -= segment;
    }
    let first_ask = answers
        .iter()
        .position(|a| matches!(a, FileDecision::AskSlow { .. }));
    assert_eq!(first_ask, Some(20), "{answers:?}");
    let asks = answers
        .iter()
        .filter(|a| matches!(a, FileDecision::AskSlow { .. }))
        .count();
    assert_eq!(asks, 1, "asked once, then the answer held");
}
