// SPDX-License-Identifier: Apache-2.0
use super::*;

const MIB: u64 = 1 << 20;
const ID: [u8; FILE_ID_LEN] = [0xF1; FILE_ID_LEN];
const LINK: [u8; LINK_ID_LEN] = [0x11; LINK_ID_LEN];
/// Three segments, the last one short.
const SHAPE: FileShape = FileShape {
    size: 2 * SEGMENT_CHUNKS * FILE_CHUNK_LEN as u64 + 12_345,
    chunk_len: FILE_CHUNK_LEN,
};

/// The segments tile the sealed file exactly: contiguous, whole chunks,
/// the last one short, none past it.
#[test]
fn segments_tile_the_sealed_file() {
    let chunk = FILE_CHUNK_LEN;
    let sizes = [
        0,
        1,
        u64::from(chunk),
        SEGMENT_CHUNKS * u64::from(chunk),
        SEGMENT_CHUNKS * u64::from(chunk) + 1,
        100 * MIB + 12_345,
        1 << 30,
    ];
    for size in sizes {
        let count = segment_count(size, chunk);
        let mut at = 0;
        for seg in 0..count {
            let bytes = segment_bytes(size, chunk, seg).unwrap();
            assert_eq!(bytes.start, at, "size {size} seg {seg}");
            assert!(bytes.end - bytes.start <= SEGMENT_CHUNKS * SEALED_CHUNK_LEN);
            assert!(
                SEGMENT_HEADER_LEN as u64 + bytes.end - bytes.start <= MAX_SEGMENT,
                "fits one Resource segment"
            );
            at = bytes.end;
        }
        assert_eq!(at, sealed_len(size, chunk), "size {size}");
        assert_eq!(segment_bytes(size, chunk, count), None);
        assert_eq!(segment_chunks(size, chunk, u64::MAX), None);
    }
    assert_eq!(segment_count(1 << 30, chunk), 1093, "1 GiB in 1093 pulls");
}

/// What a receiver holds when it asks for a segment: the plaintext of the
/// segments before it, never past the file, and the whole file past the last.
#[test]
fn bytes_before_a_segment_is_what_the_earlier_segments_hold() {
    let chunk = FILE_CHUNK_LEN;
    let segment_plain = SEGMENT_CHUNKS * u64::from(chunk);
    for size in [0, 1, segment_plain, segment_plain + 1, 100 * MIB + 12_345] {
        let count = segment_count(size, chunk);
        assert_eq!(bytes_before(size, chunk, 0), 0, "size {size}");
        for seg in 1..count {
            assert_eq!(bytes_before(size, chunk, seg), seg * segment_plain);
        }
        assert_eq!(bytes_before(size, chunk, count), size, "size {size}");
        assert_eq!(bytes_before(size, chunk, u64::MAX), size, "size {size}");
    }
}

#[test]
fn request_and_answer_round_trip_and_refuse_other_shapes() {
    // TASK-935: the holder is shown the pull key after the same header.
    for key in [None, Some([0x5B; HOLD_KEY_LEN])] {
        let req = encode_request(&ID, 7, key.as_ref());
        assert_eq!(
            req.len(),
            SEGMENT_HEADER_LEN + key.map_or(0, |_| HOLD_KEY_LEN)
        );
        assert_eq!(decode_request(&req), Some((ID, 7, key)));
        assert_eq!(decode_request(&req[..req.len() - 1]), None);
        let mut long = req.clone();
        long.push(0);
        assert_eq!(decode_request(&long), None);
    }

    let answer = encode_segment(&ID, 7, b"sealed");
    assert_eq!(decode_segment(&answer), Some((ID, 7, &b"sealed"[..])));
    assert_eq!(decode_segment(&answer[..10]), None);

    for refusal in [Refusal::NotServed, Refusal::Busy] {
        assert_eq!(Refusal::decode(&refusal.encode()), Some(refusal));
    }
    assert_eq!(Refusal::decode(&[]), None);
    assert_eq!(Refusal::decode(&[1, 0]), None);
    assert_eq!(Refusal::decode(&[3]), None);
}

/// An answer binds to the question asked on its Link: another file, another
/// segment, another Link, a second copy and a question not yet asked are all
/// refused.
#[test]
fn an_answer_binds_to_the_outstanding_request_only() {
    let now = Instant::now();
    let mut pulls = FilePulls::default();
    pulls.note_opened(LINK, ID, SHAPE, [0x22; ADDRESS_LEN], false, now);
    let seg3 = encode_segment(&ID, 3, b"x");
    assert_eq!(
        pulls.take_answer(&LINK, &seg3),
        Answer::Unasked,
        "not asked yet"
    );
    pulls.note_asked(&LINK, 3, now);

    let unasked = [
        (
            "another file",
            LINK,
            encode_segment(&[0xF2; FILE_ID_LEN], 3, b"x"),
        ),
        ("another segment", LINK, encode_segment(&ID, 4, b"x")),
        ("another Link", [0x99; LINK_ID_LEN], seg3.clone()),
        ("no header", LINK, vec![0; 5]),
    ];
    for (what, link, raw) in &unasked {
        assert_eq!(pulls.take_answer(link, raw), Answer::Unasked, "{what}");
    }
    assert_eq!(unasked.len(), 4, "execution note: every case ran");
    assert_eq!(
        pulls.take_answer(&LINK, &seg3),
        Answer::Segment {
            file_id: ID,
            segment: 3,
            sealed: b"x"
        }
    );
    assert_eq!(
        pulls.take_answer(&LINK, &seg3),
        Answer::Unasked,
        "a second copy"
    );
}

/// TASK-421: the pull rides the chat Link, and only an answer for its file
/// is its business; a text that completes on the same Link is not.
#[test]
fn a_pull_claims_its_files_answers_only() {
    let now = Instant::now();
    let mut pulls = FilePulls::default();
    pulls.note_opened(LINK, ID, SHAPE, [0x22; ADDRESS_LEN], false, now);
    let text = crate::ratchet_session::wrap_secure_resource(&[0xAB; 300]);
    let cases = [
        ("asked segment", LINK, encode_segment(&ID, 3, b"x"), true),
        ("unasked segment", LINK, encode_segment(&ID, 9, b"x"), true),
        (
            "another file",
            LINK,
            encode_segment(&[0xF2; FILE_ID_LEN], 3, b"x"),
            false,
        ),
        ("a text on the Link", LINK, text.clone(), false),
        ("shorter than a header", LINK, vec![0; 5], false),
        ("a Link with no pull", [0x99; LINK_ID_LEN], text, false),
    ];
    for (what, link, raw, claimed) in &cases {
        assert_eq!(pulls.claims(link, raw), *claimed, "{what}");
    }
    assert_eq!(cases.len(), 6, "execution note: every case ran");
}

#[test]
fn the_cap_the_retry_pause_and_the_stall() {
    let t0 = Instant::now();
    let mut pulls = FilePulls::default();
    let other = [0xF2; FILE_ID_LEN];
    assert!(pulls.may_start(&ID, false, t0));
    pulls.note_opened(LINK, ID, SHAPE, [0x22; ADDRESS_LEN], false, t0);
    assert!(!pulls.may_start(&ID, false, t0), "one pull per file");
    pulls.note_opened(
        [0x12; LINK_ID_LEN],
        other,
        SHAPE,
        [0x22; ADDRESS_LEN],
        false,
        t0,
    );
    assert!(!pulls.may_start(&[0xF3; FILE_ID_LEN], false, t0), "the cap");

    pulls.note_asked(&LINK, 0, t0);
    let t1 = t0 + PULL_STALL / 2;
    pulls.note_written(&LINK, MIB, t1);
    let t2 = t0 + PULL_STALL;
    let stalled: Vec<_> = pulls
        .take_stalled(t2)
        .into_iter()
        .map(|p| p.file_id)
        .collect();
    assert_eq!(stalled, [other], "progress keeps a pull alive");
    assert!(
        !pulls.may_start(&other, false, t2 + PULL_RETRY / 2),
        "paused"
    );
    assert!(pulls.may_start(&other, false, t2 + PULL_RETRY));

    assert!(pulls.end(&LINK, None).is_some());
    assert!(
        pulls.may_start(&ID, false, t2),
        "a finished pull does not pause"
    );
    assert!(pulls.is_empty());
}

/// A segment slower than the stall bound: its parts keep the pull alive,
/// and only the silence after the last one is a stall. They count no bytes:
/// the rate is what was written.
#[test]
fn parts_keep_a_slow_segment_alive() {
    let t0 = Instant::now();
    let mut pulls = FilePulls::default();
    pulls.note_opened(LINK, ID, SHAPE, [0x22; ADDRESS_LEN], false, t0);
    pulls.note_asked(&LINK, 0, t0);
    let mut t = t0;
    for _ in 0..4 {
        t += PULL_STALL / 2;
        pulls.note_alive(&LINK, t);
        assert!(pulls.take_stalled(t).is_empty(), "alive at {:?}", t - t0);
    }
    assert!(t - t0 > PULL_STALL, "the segment outlasted the bound");
    assert_eq!(
        pulls.get(&LINK).unwrap().rate(t),
        None,
        "nothing written yet"
    );
    assert_eq!(pulls.take_stalled(t + PULL_STALL).len(), 1, "then silence");
}

/// TASK-437: a request nothing answers is asked again after
/// [`reask_after`], and again after each repeat; a part resets the wait. The
/// repeats do not keep the pull alive: a Link that answers nothing still
/// stalls at [`PULL_STALL`] from the first ask.
#[test]
fn an_unanswered_request_is_asked_again_and_still_stalls() {
    let after = Duration::from_secs(15);
    let t0 = Instant::now();
    let mut pulls = FilePulls::default();
    pulls.note_opened(LINK, ID, SHAPE, [0x22; ADDRESS_LEN], false, t0);
    assert!(
        pulls.unanswered(t0 + after, |_| after).is_empty(),
        "not yet asked"
    );
    pulls.note_asked(&LINK, 1, t0);
    assert!(pulls.unanswered(t0 + after / 2, |_| after).is_empty());
    assert_eq!(pulls.unanswered(t0 + after, |_| after), [LINK]);

    let mut t = t0;
    while t + after < t0 + PULL_STALL {
        t += after;
        assert_eq!(pulls.unanswered(t, |_| after), [LINK], "at {:?}", t - t0);
        pulls.note_reasked(&LINK, t);
        assert!(pulls.unanswered(t, |_| after).is_empty(), "just asked");
        assert!(pulls.take_stalled(t).is_empty(), "at {:?}", t - t0);
    }
    assert_eq!(
        pulls.take_stalled(t0 + PULL_STALL).len(),
        1,
        "repeats are no answer"
    );

    pulls.note_opened(LINK, ID, SHAPE, [0x22; ADDRESS_LEN], false, t0);
    pulls.note_asked(&LINK, 1, t0);
    pulls.note_alive(&LINK, t0 + after / 2);
    assert!(
        pulls.unanswered(t0 + after, |_| after).is_empty(),
        "a part answered"
    );
}

/// TASK-822: the wait is one part timeout from the Link RTT, the window the
/// sender's own advertisement repeats on — not its whole advertisement
/// budget and the request grace (15 s on a fast Link), which was the whole
/// cost of one lost request.
#[test]
fn reask_waits_one_part_timeout() {
    use min_resource::consts::PART_RTX_TIMEOUT;
    // The floor (`MIN_PART_RTX_TIMEOUT`) on a fast Link; 2 x RTT on a slow one.
    for (rtt, rtx) in [
        (Some(0.01), 1.0),
        (Some(3.0), 6.0),
        (None, PART_RTX_TIMEOUT),
    ] {
        assert_eq!(
            reask_after(rtt),
            Duration::from_secs_f64(rtx),
            "rtt {rtt:?}"
        );
    }
}

#[test]
fn busy_asks_again_after_its_pause_and_rate_is_measured() {
    let t0 = Instant::now();
    let mut pulls = FilePulls::default();
    pulls.note_opened(LINK, ID, SHAPE, [0x22; ADDRESS_LEN], false, t0);
    assert!(pulls.due_again(t0 + BUSY_RETRY).is_empty(), "not yet asked");
    pulls.note_asked(&LINK, 0, t0);
    assert_eq!(pulls.get(&LINK).unwrap().rate(t0), None);
    pulls.note_busy(&LINK, t0);
    assert!(pulls.due_again(t0).is_empty());
    assert_eq!(pulls.due_again(t0 + BUSY_RETRY), [(LINK, ID)]);

    pulls.note_asked(&LINK, 0, t0 + BUSY_RETRY);
    pulls.note_written(&LINK, 4 * MIB, t0 + Duration::from_secs(2));
    assert_eq!(
        pulls.get(&LINK).unwrap().rate(t0 + Duration::from_secs(2)),
        Some(2 * MIB),
        "from the first ask, the busy pause included"
    );
}

/// TASK-336: with a holder, each failure turns to the other source; a
/// refusal turns at once, and only a refusal from both ends the pull.
/// Without a holder every try goes to the sender. TASK-799: the holder
/// comes first — a reference names one only when the sender was out of
/// reach.
#[test]
fn a_pull_alternates_between_sender_and_holder() {
    let t0 = Instant::now();
    let mut pulls = FilePulls::default();
    assert!(pulls.from_holder(&ID, true), "the holder first");
    pulls.note_failed(ID, true, t0);
    assert!(!pulls.from_holder(&ID, true), "after the holder failed");
    assert!(!pulls.from_holder(&ID, false), "no holder, no turn");

    assert!(!pulls.may_start(&ID, true, t0), "the holder pauses");
    assert!(pulls.may_start(&ID, false, t0), "its sender does not");
    pulls.note_opened(LINK, ID, SHAPE, [0x9A; ADDRESS_LEN], false, t0 + PULL_RETRY);
    pulls.end(&LINK, Some(t0 + PULL_RETRY));
    assert!(pulls.from_holder(&ID, true), "after the sender failed");

    assert!(!pulls.note_refused(ID, true), "the sender is left");
    assert!(!pulls.from_holder(&ID, true));
    assert!(pulls.note_refused(ID, false), "both refused");
    assert!(pulls.from_holder(&ID, true), "forgotten once it ends");
}

/// TASK-795: the first failed Link of a pull resumes at once and still
/// turns to the other source, as every failure does (TASK-336). Measured on
/// the `mixed_holder` row: with the sender gone, staying on it cost a second
/// failed Link before the holder was asked.
#[test]
fn a_first_failed_link_resumes_at_once_on_the_other_source() {
    let t0 = Instant::now();
    let mut pulls = FilePulls::default();
    // TASK-799: with a holder named, the first try asks the holder.
    assert!(pulls.from_holder(&ID, true), "the holder first");
    pulls.note_opened(LINK, ID, SHAPE, [0x22; ADDRESS_LEN], true, t0);
    let (_, pause) = pulls.end_failed(&LINK, t0).expect("a pull on the Link");
    assert_eq!(pause, Duration::ZERO, "the first failure has no pause");
    assert!(
        !pulls.from_holder(&ID, true),
        "the next try asks the sender"
    );
    assert!(pulls.may_start(&ID, false, t0), "the sender at once");
    assert!(pulls.may_start(&ID, true, t0), "the holder has no pause");
}

/// TASK-420: the pull knows its answer by the length the sender's Resource
/// declares, before the answer is assembled and its header read; another
/// Resource on the same Link, or one before the question, is not its own.
#[test]
fn a_pull_knows_its_answer_by_length() {
    let t0 = Instant::now();
    let mut pulls = FilePulls::default();
    let answer_len = |segment| SHAPE.answer_len(segment).unwrap();
    assert!(!pulls.answers_asked(&LINK, answer_len(0)), "no pull");
    pulls.note_opened(LINK, ID, SHAPE, [0x22; ADDRESS_LEN], false, t0);
    assert!(
        !pulls.answers_asked(&LINK, answer_len(0)),
        "nothing asked yet: the Link comes up"
    );
    pulls.note_asked(&LINK, 2, t0);
    assert!(
        pulls.answers_asked(&LINK, answer_len(2)),
        "the short last segment"
    );
    assert!(
        !pulls.answers_asked(&LINK, answer_len(0)),
        "a whole segment's length is not the last one's"
    );
    assert!(!pulls.answers_asked(&LINK, 400), "a long text");
    assert!(
        !pulls.answers_asked(&[0x12; LINK_ID_LEN], answer_len(2)),
        "another Link"
    );
    assert_eq!(
        answer_len(0),
        (SEGMENT_HEADER_LEN as u64) + SEGMENT_CHUNKS * SEALED_CHUNK_LEN,
        "a whole segment: the header and fifteen sealed chunks"
    );
}

/// TASK-420: progress while a segment crosses — from what the earlier
/// segments hold, never the segment's end before it is written, at most one
/// a [`PROGRESS_EVERY`], none for a whole answer and none once paused.
#[test]
fn progress_of_a_segment_in_flight() {
    let t0 = Instant::now();
    let mut pulls = FilePulls::default();
    pulls.note_opened(LINK, ID, SHAPE, [0x22; ADDRESS_LEN], false, t0);
    let segment_plain = SEGMENT_CHUNKS * u64::from(FILE_CHUNK_LEN);
    pulls.note_asked(&LINK, 0, t0);
    pulls.note_written(&LINK, segment_plain, t0);
    pulls.note_asked(&LINK, 1, t0);

    let first = pulls
        .part_progress(&LINK, 0.25, t0 + Duration::from_secs(10))
        .expect("the first part is told at once");
    assert_eq!(first.file_id, ID);
    assert_eq!(first.size, SHAPE.size);
    assert_eq!(first.received, segment_plain + segment_plain / 4);
    assert!(first.eta_secs > 0);
    assert_eq!(
        pulls.part_progress(&LINK, 0.5, t0 + Duration::from_millis(10_999)),
        None,
        "within a second of the last"
    );
    let later = pulls
        .part_progress(&LINK, 0.999_999_9, t0 + Duration::from_secs(11))
        .expect("a second later");
    assert_eq!(later.received, 2 * segment_plain - 1, "short of the end");
    let t2 = t0 + Duration::from_secs(20);
    assert_eq!(
        pulls.part_progress(&LINK, 1.0, t2),
        None,
        "whole: the answer decides"
    );

    pulls.note_paused(&ID);
    assert_eq!(pulls.part_progress(&LINK, 0.6, t2), None, "paused");
    assert!(pulls.note_tapped(&ID), "a pull still runs");
    assert!(
        pulls.part_progress(&LINK, 0.6, t2).is_some(),
        "tapped again"
    );
}

/// TASK-420: why a pull may not start, the tap that lifts a retry pause,
/// and the queue told once.
#[test]
fn the_start_gate_and_the_tap() {
    let t0 = Instant::now();
    let mut pulls = FilePulls::default();
    let (second, third) = ([0xF2; FILE_ID_LEN], [0xF3; FILE_ID_LEN]);
    pulls.note_failed(ID, false, t0);
    assert_eq!(pulls.start_gate(&ID, false, t0), StartGate::Paused);
    assert!(!pulls.note_tapped(&ID), "no pull runs");
    assert_eq!(
        pulls.start_gate(&ID, false, t0),
        StartGate::Go,
        "the tap does not wait out the pause"
    );

    pulls.note_opened(LINK, ID, SHAPE, [0x22; ADDRESS_LEN], false, t0);
    assert_eq!(pulls.start_gate(&ID, false, t0), StartGate::Running);
    let other_link = [0x12; LINK_ID_LEN];
    pulls.note_opened(other_link, second, SHAPE, [0x22; ADDRESS_LEN], false, t0);
    assert_eq!(pulls.start_gate(&third, false, t0), StartGate::Full);
    assert!(pulls.note_queued(third), "told the first time");
    assert!(!pulls.note_queued(third), "not at every tick");
    assert!(!pulls.note_tapped(&third));
    assert!(pulls.note_queued(third), "a tap is answered again");
    pulls.end(&LINK, None);
    pulls.note_opened(LINK, third, SHAPE, [0x22; ADDRESS_LEN], false, t0);
    pulls.end(&LINK, None);
    pulls.note_opened(LINK, ID, SHAPE, [0x22; ADDRESS_LEN], false, t0);
    assert_eq!(pulls.start_gate(&third, false, t0), StartGate::Full);
    assert!(pulls.note_queued(third), "it started since: told again");
}

/// TASK-587 item 2: two senders that answer every ask with "busy" hold
/// both slots for good — `note_busy` resets the stall clock, the pull asks
/// again each `BUSY_RETRY`, and a third, honest file never starts. Ten
/// minutes of that must free a slot at some point.
#[test]
fn busy_forever_senders_do_not_hold_the_slots_for_good() {
    let t0 = Instant::now();
    let mut pulls = FilePulls::default();
    let (a, b) = ([0x21; LINK_ID_LEN], [0x22; LINK_ID_LEN]);
    let honest = [0xF9; FILE_ID_LEN];
    for (link, file) in [(a, [0xA1; FILE_ID_LEN]), (b, [0xB1; FILE_ID_LEN])] {
        pulls.note_opened(link, file, SHAPE, [0x33; ADDRESS_LEN], false, t0);
        pulls.note_asked(&link, 0, t0);
        pulls.note_busy(&link, t0);
    }
    assert_eq!(
        pulls.start_gate(&honest, false, t0),
        StartGate::Full,
        "control"
    );
    let mut asked_again = 0;
    let mut go_at = None;
    for step in 1..=600u64 {
        let t = t0 + Duration::from_secs(step);
        for (link, _) in pulls.due_again(t) {
            asked_again += 1;
            pulls.note_asked(&link, 0, t);
            pulls.note_busy(&link, t);
        }
        pulls.take_stalled(t);
        if pulls.start_gate(&honest, false, t) == StartGate::Go {
            go_at = Some(step);
            break;
        }
    }
    assert!(asked_again > 0, "control: the busy pulls were asked again");
    assert_eq!(
        go_at,
        Some(BUSY_GIVE_UP.as_secs()),
        "the honest file never got a slot in 600 s ({asked_again} busy answers)"
    );
}

/// TASK-638, the cure's own question: progress between busy answers starts
/// the count again, so a sender that is busy now and then, and serves in
/// between, keeps its pull.
#[test]
fn a_sender_busy_now_and_then_keeps_its_pull() {
    let t0 = Instant::now();
    let mut pulls = FilePulls::default();
    pulls.note_opened(LINK, ID, SHAPE, [0x33; ADDRESS_LEN], false, t0);
    for step in 0..10u64 {
        let t = t0 + BUSY_GIVE_UP / 2 * step as u32;
        pulls.note_asked(&LINK, 0, t);
        pulls.note_busy(&LINK, t);
        pulls.note_written(&LINK, 1, t + Duration::from_secs(1));
        assert!(
            pulls.take_stalled(t + Duration::from_secs(2)).is_empty(),
            "step {step}"
        );
    }
    assert!(pulls.carries(&LINK), "a serving sender's pull ended");
}

/// TASK-587 item 8: a pull that finished leaves its sender's refusal
/// behind; the next pull of the same file then counts it, and one refusal
/// of the holder reads as "both refused".
#[test]
fn a_finished_pull_leaves_no_refusal_behind() {
    let t0 = Instant::now();
    let mut pulls = FilePulls::default();
    assert!(
        !pulls.note_refused(ID, false),
        "control: one refusal is not both"
    );
    pulls.note_opened(LINK, ID, SHAPE, [0x22; ADDRESS_LEN], true, t0);
    assert!(pulls.end(&LINK, None).is_some(), "the pull finished");
    pulls.note_finished(&ID);
    assert!(
        !pulls.note_refused(ID, true),
        "a refusal from before the finished pull still counted"
    );
}

/// TASK-587 item 8, the cure's own question: a refusal ends its pull with
/// `end(.., None)` before it is noted (`node/file_pull.rs`, `NotServed`),
/// so ending must not forget the other source's refusal — or "both
/// refused" never comes and the pull turns between them for good.
#[test]
fn refusals_from_both_sources_still_add_up() {
    let t0 = Instant::now();
    let mut pulls = FilePulls::default();
    pulls.note_opened(LINK, ID, SHAPE, [0x22; ADDRESS_LEN], false, t0);
    assert!(pulls.end(&LINK, None).is_some());
    assert!(
        !pulls.note_refused(ID, false),
        "the sender refused: one of two"
    );
    pulls.note_opened(LINK, ID, SHAPE, [0x22; ADDRESS_LEN], true, t0);
    assert!(pulls.end(&LINK, None).is_some());
    assert!(pulls.note_refused(ID, true), "the holder refused too: both");
}

/// TASK-701: stale restarts without progress: the first resumes at once,
/// each next one waits a pause doubling from `PULL_RETRY` up to
/// `STALE_RETRY_MAX`; a written segment starts the count over.
#[test]
fn stale_restarts_without_progress_back_off_and_progress_resets_them() {
    let t0 = Instant::now();
    let mut pulls = FilePulls::default();
    let peer = [0x22; ADDRESS_LEN];
    let mut pauses = Vec::new();
    for _ in 0..8 {
        assert!(pulls.may_start(&ID, false, t0), "the pause is over");
        pulls.note_opened(LINK, ID, SHAPE, peer, false, t0);
        let (pull, pause) = pulls.end_stale(&LINK, t0).expect("a pull on the Link");
        assert_eq!(pull.file_id, ID);
        if let Some(pause) = pause {
            assert!(!pulls.may_start(&ID, false, t0 + pause - Duration::from_millis(1)));
            assert!(pulls.may_start(&ID, false, t0 + pause));
            pulls.note_tapped(&ID);
        }
        pauses.push(pause.map(|p| p.as_secs()));
    }
    assert_eq!(
        pauses,
        [
            None,
            Some(30),
            Some(60),
            Some(120),
            Some(240),
            Some(480),
            Some(900),
            Some(900)
        ]
    );

    pulls.note_opened(LINK, ID, SHAPE, peer, false, t0);
    pulls.note_asked(&LINK, 0, t0);
    pulls.note_written(&LINK, MIB, t0);
    let (_, pause) = pulls.end_stale(&LINK, t0).expect("a pull on the Link");
    assert_eq!(pause, None, "a written segment starts the count over");
    assert!(pulls.end_stale(&LINK, t0).is_none(), "the pull is gone");
}

/// TASK-706: a pull whose Link failed (the LinkRequest or the PQ upgrade
/// came to nothing) counts with the stale restarts: the pause doubles as
/// `stale_pause` does; a written segment starts the count over. TASK-795:
/// the first failure in a row resumes at once, as a stale end does (it was
/// `PULL_RETRY`, and a lost `LinkProof` paid it on top of the proof's wait).
#[test]
fn failed_links_without_progress_back_off_and_progress_resets_them() {
    let t0 = Instant::now();
    let mut pulls = FilePulls::default();
    let peer = [0x22; ADDRESS_LEN];
    let mut pauses = Vec::new();
    for _ in 0..8 {
        assert!(pulls.may_start(&ID, false, t0), "the pause is over");
        pulls.note_opened(LINK, ID, SHAPE, peer, false, t0);
        let (pull, pause) = pulls.end_failed(&LINK, t0).expect("a pull on the Link");
        assert_eq!(pull.file_id, ID);
        if pause.is_zero() {
            assert!(
                pulls.may_start(&ID, false, t0),
                "the first failure resumes at once"
            );
        } else {
            assert!(!pulls.may_start(&ID, false, t0 + pause - Duration::from_millis(1)));
            assert!(pulls.may_start(&ID, false, t0 + pause));
        }
        pulls.note_tapped(&ID);
        pauses.push(pause.as_secs());
    }
    assert_eq!(pauses, [0, 30, 60, 120, 240, 480, 900, 900]);

    pulls.note_opened(LINK, ID, SHAPE, peer, false, t0);
    pulls.note_asked(&LINK, 0, t0);
    pulls.note_written(&LINK, MIB, t0);
    let (_, pause) = pulls.end_failed(&LINK, t0).expect("a pull on the Link");
    assert_eq!(
        pause,
        Duration::ZERO,
        "a written segment starts the count over"
    );
    assert!(pulls.end_failed(&LINK, t0).is_none(), "the pull is gone");
}

/// TASK-770: a partial file left by a pull under the lock resumes after the
/// segments it holds whole: one byte short of a segment's end holds the
/// segments before it only. The last segment is never counted held, as
/// its rename to the sealed file did not happen.
#[test]
fn a_partial_file_holds_the_whole_segments_before_its_end() {
    let (size, chunk) = (3 * MIB + 12_345, FILE_CHUNK_LEN);
    let count = segment_count(size, chunk);
    assert_eq!(count, 4, "scene: four segments");
    assert_eq!(segments_held(size, chunk, 0), 0);
    for seg in 0..count - 1 {
        let end = segment_bytes(size, chunk, seg).unwrap().end;
        assert_eq!(segments_held(size, chunk, end - 1), seg, "short of {seg}");
        assert_eq!(segments_held(size, chunk, end), seg + 1, "whole {seg}");
    }
    let whole = segment_bytes(size, chunk, count - 1).unwrap().end;
    assert_eq!(
        segments_held(size, chunk, whole),
        count - 1,
        "never the last"
    );
}

/// TASK-911: a pull that moved to Wi-Fi and came up on Bluetooth again moves
/// once more after a pause that doubles up to `MOVE_RETRY_MAX`; another
/// connection, or the same one gone and back, is taken at once.
#[test]
fn a_pull_moves_to_the_same_connection_again_after_a_growing_pause() {
    let wifi = |last: u16| TransportAddr::Udp {
        addr: std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, last),
        scope_id: 1,
    };
    let mut now = Instant::now();
    let mut pulls = FilePulls::default();
    let open = |pulls: &mut FilePulls, now| {
        pulls.note_opened(LINK, ID, SHAPE, [0x22; ADDRESS_LEN], false, now);
    };
    open(&mut pulls, now);
    assert!(pulls.end_to_move(&LINK, wifi(1), now).is_some());
    for secs in [60, 120, 240, 480, 900, 900] {
        open(&mut pulls, now);
        let pause = Duration::from_secs(secs);
        let early = now + pause - Duration::from_millis(1);
        assert!(
            pulls.end_to_move(&LINK, wifi(1), early).is_none(),
            "{secs} s"
        );
        now += pause;
        assert!(pulls.end_to_move(&LINK, wifi(1), now).is_some(), "{secs} s");
    }
    open(&mut pulls, now);
    assert!(
        pulls.end_to_move(&LINK, wifi(2), now).is_some(),
        "another one"
    );
    assert_eq!(
        pulls.take_move(&ID),
        Some(wifi(2)),
        "its request goes there"
    );
    assert_eq!(pulls.take_move(&ID), None, "and the next one everywhere");
    open(&mut pulls, now);
    assert!(pulls.end_to_move(&LINK, wifi(2), now).is_none());
    assert_eq!(pulls.take_move(&ID), None, "no move, no request");
    pulls.forget_moves_to(&wifi(2));
    assert!(
        pulls.end_to_move(&LINK, wifi(2), now).is_some(),
        "gone and back"
    );
}
