// SPDX-License-Identifier: Apache-2.0
use std::time::Duration;

use super::*;
use crate::file_pull::encode_segment;

const ID: [u8; FILE_ID_LEN] = [0xF1; FILE_ID_LEN];
const NODE: [u8; ADDRESS_LEN] = [0x9A; ADDRESS_LEN];
const LINK: [u8; LINK_ID_LEN] = [0x11; LINK_ID_LEN];

fn request(stamp: Option<PutStamp>) -> PutRequest {
    PutRequest {
        file_id: ID,
        pull_commit: [0xB0; HOLD_COMMIT_LEN],
        put_key: [0xA0; HOLD_KEY_LEN],
        size: (1 << 30) + 7,
        chunk_len: 64 * 1024,
        stamp,
    }
}

const STAMP: PutStamp = PutStamp {
    epoch: 0x0102_0304_0506_0708,
    stamp: [0x5A; STAMP_SIZE],
};

/// The question round-trips, unpaid and paid, and anything but its two exact
/// lengths is no question.
#[test]
fn a_put_request_round_trips_and_only_at_its_lengths() {
    for (stamp, len) in [
        (None, PUT_REQUEST_LEN),
        (Some(STAMP), PUT_REQUEST_LEN + PUT_STAMP_LEN),
    ] {
        let req = request(stamp);
        let wire = req.encode();
        assert_eq!(wire.len(), len);
        assert_eq!(PutRequest::decode(&wire), Some(req));
        assert_eq!(PutRequest::decode(&wire[..len - 1]), None);
        let mut long = wire.clone();
        long.push(0);
        assert_eq!(PutRequest::decode(&long), None);
    }
}

/// TASK-935: a stamp pays for one claim, on one node, in one hour: the work
/// covers every field of the claim, the node and the epoch, and not the
/// stamp itself.
#[test]
fn a_claims_work_covers_the_claim_the_node_and_the_hour() {
    let base = request(None);
    let work = base.stamp_material(&NODE, 7);
    assert_eq!(work, request(Some(STAMP)).stamp_material(&NODE, 7));
    let mut others = vec![
        base.stamp_material(&[0x9B; ADDRESS_LEN], 7),
        base.stamp_material(&NODE, 8),
    ];
    for (field, change) in [
        ("file", (|r| r.file_id[0] ^= 1) as fn(&mut PutRequest)),
        ("pull commit", |r| r.pull_commit[0] ^= 1),
        ("put key", |r| r.put_key[0] ^= 1),
        ("size", |r| r.size += 1),
        ("chunk", |r| r.chunk_len += 1),
    ] {
        let mut other = base;
        change(&mut other);
        assert_ne!(other, base, "{field}");
        others.push(other.stamp_material(&NODE, 7));
    }
    others.push(work);
    others.sort_unstable();
    others.dedup();
    assert_eq!(others.len(), 8, "every change is other work");
}

/// TASK-935: one stamp is worked at a time; it outlives its Link and goes
/// out on the next; and a node that takes none ends the upload.
#[test]
fn a_claims_payment_outlives_its_link_and_ends() {
    let t0 = Instant::now();
    let mut ups = FileUploads::default();
    ups.note_opened(LINK, ID, NODE, t0);
    ups.note_asked(&LINK, t0);
    assert_eq!(ups.stamp_of(&ID), None);
    assert!(ups.start_paying(ID));
    assert!(!ups.start_paying(ID), "one is worked already");
    assert!(
        ups.take_stalled(t0 + PULL_STALL).is_empty(),
        "the node owes nothing while the stamp is worked"
    );

    // The Link dies; no other is raised while the work runs.
    ups.end(&LINK, None);
    assert!(!ups.may_start(&ID, t0));
    assert_eq!(ups.note_paid(&ID, Some(STAMP), t0), None);
    assert!(ups.may_start(&ID, t0));
    assert_eq!(ups.stamp_of(&ID), Some(STAMP), "kept for the next Link");

    // Refused: the next price drops it, and the third is the last.
    let at = t0 + PULL_STALL;
    ups.note_opened(LINK, ID, NODE, t0);
    for _ in 1..MAX_CLAIM_STAMPS {
        assert!(ups.start_paying(ID));
        assert_eq!(ups.stamp_of(&ID), None);
        assert_eq!(ups.note_paid(&ID, Some(STAMP), at), Some(LINK));
        assert!(ups.take_stalled(at).is_empty(), "it waits anew");
    }
    assert!(!ups.start_paying(ID), "no stamp was taken");

    // Taken: the count starts over.
    ups.forget_payment(&ID);
    assert_eq!(ups.stamp_of(&ID), None);
    assert!(ups.start_paying(ID));
}

/// Every answer round-trips; a body that is none of them is no answer.
#[test]
fn every_put_answer_round_trips() {
    let answers = [
        PutAnswer::Upload { next_segment: 0 },
        PutAnswer::Upload {
            next_segment: 0x0102_0304,
        },
        PutAnswer::Complete,
        PutAnswer::Refused(PutRefusal::Off),
        PutAnswer::Refused(PutRefusal::TooBig),
        PutAnswer::Refused(PutRefusal::Full),
        PutAnswer::Refused(PutRefusal::Taken),
        PutAnswer::Pay {
            cost: 14,
            epoch: 0x0102_0304_0506_0708,
        },
        PutAnswer::Later,
    ];
    for answer in answers {
        assert_eq!(PutAnswer::decode(&answer.encode()), Some(answer));
    }
    for junk in [
        &[][..],
        &[0, 1, 2],
        &[2],
        &[7],
        &[7; 14],
        &[8, 0],
        &[9],
        &[1, 0],
    ] {
        assert_eq!(PutAnswer::decode(junk), None, "{junk:?}");
    }
}

/// The node takes only the segment it named, once; another file, another
/// segment, or a second copy is refused.
#[test]
fn the_node_takes_only_the_segment_it_named() {
    let mut pn = PnUploads::default();
    let raw = encode_segment(&ID, 3, b"sealed");
    assert_eq!(pn.take(&LINK, &raw), None, "nothing named");
    pn.expect(LINK, ID, 3);
    assert!(pn.carries(&LINK));
    assert_eq!(pn.take(&LINK, &raw), Some((ID, 3, &b"sealed"[..])));
    assert_eq!(pn.take(&LINK, &raw), None, "spent");
    pn.expect(LINK, ID, 4);
    assert_eq!(pn.take(&LINK, &raw), None, "another segment");
    assert!(!pn.carries(&LINK), "spent on a mismatch too");
    pn.expect(LINK, [0xF2; FILE_ID_LEN], 3);
    assert_eq!(pn.take(&LINK, &raw), None, "another file");
    pn.expect(LINK, ID, 3);
    pn.retain_live(|_| false);
    assert!(!pn.carries(&LINK), "a dead Link takes its expectation");
}

/// One upload at a time; the question is due again once a sent segment
/// left the Link, and never while the Link comes up or a question is out.
#[test]
fn an_upload_asks_again_only_when_its_segment_left_the_link() {
    let t0 = Instant::now();
    let mut ups = FileUploads::default();
    assert!(ups.may_start(&ID, t0));
    ups.note_opened(LINK, ID, NODE, t0);
    assert!(!ups.may_start(&[0xF2; FILE_ID_LEN], t0), "cap of one");
    assert_eq!(ups.link_of(&ID), Some(LINK));

    assert!(ups.due_again(|_| true).is_empty(), "the Link comes up");
    ups.note_asked(&LINK, t0);
    assert!(ups.due_again(|_| true).is_empty(), "asked");

    ups.note_sent(&LINK, 2, t0);
    assert!(ups.due_again(|_| false).is_empty(), "still sending");
    assert_eq!(ups.due_again(|_| true), vec![LINK]);
}

/// A stalled upload ends and its file waits the retry pause; a settled one
/// does not wait.
#[test]
fn a_stalled_upload_waits_before_it_starts_again() {
    let t0 = Instant::now();
    let mut ups = FileUploads::default();
    ups.note_opened(LINK, ID, NODE, t0);
    ups.note_alive(&LINK, t0 + Duration::from_secs(60));
    assert!(ups.take_stalled(t0 + PULL_STALL).is_empty(), "alive");
    let at = t0 + Duration::from_secs(60) + PULL_STALL;
    assert_eq!(ups.take_stalled(at).len(), 1);
    assert!(!ups.carries(&LINK));
    assert!(!ups.may_start(&ID, at));
    assert!(ups.may_start(&ID, at + PULL_RETRY));

    ups.note_opened(LINK, ID, NODE, at);
    assert!(ups.end(&LINK, None).is_some());
    assert!(ups.may_start(&ID, at), "settled: no pause");
}

/// "Not over BLE" runs only while a peer that is not BLE is connected; a
/// UDP peer told gone without its scope is gone. "Never" never runs.
#[test]
fn not_over_ble_runs_only_with_a_peer_that_is_not_ble() {
    use std::net::Ipv6Addr;
    let mut ups = FileUploads::default();
    assert!(ups.may_run(UploadMode::Auto));
    assert!(ups.may_run(UploadMode::ButtonOnly));
    assert!(!ups.may_run(UploadMode::Never));
    assert!(!ups.may_run(UploadMode::NotOverBle), "no peer");
    ups.note_peer(TransportAddr::Ble([7; ADDRESS_LEN]), true);
    assert!(!ups.may_run(UploadMode::NotOverBle), "BLE only");
    let udp = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    ups.note_peer(
        TransportAddr::Udp {
            addr: udp,
            scope_id: 3,
        },
        true,
    );
    assert!(ups.may_run(UploadMode::NotOverBle));
    ups.note_peer(
        TransportAddr::Udp {
            addr: udp,
            scope_id: 0,
        },
        false,
    );
    assert!(
        !ups.may_run(UploadMode::NotOverBle),
        "gone without its scope"
    );
    let tcp = TransportAddr::Tcp("10.0.0.2:4242".parse().unwrap());
    ups.note_peer(tcp, true);
    assert!(ups.may_run(UploadMode::NotOverBle));
    assert!(!ups.may_run(UploadMode::Never));
    ups.note_peer(tcp, false);
    assert!(!ups.may_run(UploadMode::NotOverBle));
}

/// TASK-587 item 4: a node that proves every segment but never writes it
/// (a persistent write error answers `Upload` of the same segment again)
/// keeps the sender sending that segment for good — each send resets the
/// stall clock. 200 sends of one segment, 5 s apart, must end the upload.
#[test]
fn an_upload_stuck_on_one_segment_ends() {
    let t0 = Instant::now();
    let mut ups = FileUploads::default();
    ups.note_opened(LINK, ID, NODE, t0);
    let mut ended = false;
    for i in 0..200u64 {
        let t = t0 + Duration::from_secs(5 * i);
        ups.note_asked(&LINK, t);
        ups.note_sent(&LINK, 0, t);
        if !ups.take_stalled(t).is_empty() || !ups.carries(&LINK) {
            ended = true;
            break;
        }
    }
    let sent = ups.get(&LINK).map_or(0, |u| u.segments_sent);
    assert!(
        ended,
        "segment 0 was sent {sent} times and the upload goes on"
    );
}

/// TASK-638, the cure's own question: an upload that moves on, one segment
/// after another, is not counted as stuck however many segments it sends.
#[test]
fn an_upload_that_moves_on_is_not_stuck() {
    let t0 = Instant::now();
    let mut ups = FileUploads::default();
    ups.note_opened(LINK, ID, NODE, t0);
    for segment in 0..50u32 {
        let t = t0 + Duration::from_secs(5 * u64::from(segment));
        ups.note_asked(&LINK, t);
        ups.note_sent(&LINK, segment, t);
        // A failed send of the same segment, once: it is repeated.
        ups.note_asked(&LINK, t);
        ups.note_sent(&LINK, segment, t);
        assert!(ups.take_stalled(t).is_empty(), "segment {segment}");
    }
    assert!(ups.carries(&LINK));
}
