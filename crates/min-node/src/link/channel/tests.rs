// SPDX-License-Identifier: Apache-2.0
use super::*;

fn message(data: &[u8]) -> StreamDataMessage {
    StreamDataMessage {
        stream_id: 7,
        eof: false,
        compressed: false,
        data: data.to_vec(),
    }
}

fn frame(sequence: u16, data: &[u8]) -> Vec<u8> {
    Envelope {
        msgtype: min_packet::SMT_STREAM_DATA,
        sequence,
        data: message(data).to_bytes().unwrap(),
    }
    .to_bytes()
}

#[test]
fn a_reordered_frame_is_held_and_proved_then_released_in_order() {
    let mut c = LinkChannel::new(None, min_packet::LINK_MDU);
    let ahead = c.receive(&frame(1, b"second"));
    assert_eq!(ahead.messages, vec![], "held behind the gap");
    assert_eq!(ahead.proof, Some(1), "held is kept, so it is proved");
    let gap = c.receive(&frame(0, b"first"));
    assert_eq!(gap.messages, vec![message(b"first"), message(b"second")]);
    assert_eq!(gap.proof, Some(0));
}

#[test]
fn a_repeat_of_a_delivered_frame_is_proved_again() {
    let mut c = LinkChannel::new(None, min_packet::LINK_MDU);
    assert_eq!(c.receive(&frame(0, b"x")).messages.len(), 1);
    let again = c.receive(&frame(0, b"x"));
    assert_eq!(again.messages, vec![], "delivered once");
    assert_eq!(again.proof, Some(0), "its proof was lost: prove again");
}

#[test]
fn a_frame_beyond_the_window_is_not_proved() {
    let mut c = LinkChannel::new(None, min_packet::LINK_MDU);
    let far = c.receive(&frame(min_channel::WINDOW_MAX, b"x"));
    assert_eq!(far, ChannelReceived::default());
}

#[test]
fn an_unregistered_message_type_is_not_proved() {
    let mut c = LinkChannel::new(None, min_packet::LINK_MDU);
    let raw = Envelope {
        msgtype: 0x0042,
        sequence: 0,
        data: b"x".to_vec(),
    }
    .to_bytes();
    assert_eq!(c.receive(&raw), ChannelReceived::default());
}

#[test]
fn a_proof_frees_the_window_and_a_second_one_proves_nothing() {
    let now = Instant::now();
    let mut c = LinkChannel::new(None, min_packet::LINK_MDU);
    let first = c.send(&message(b"a"), now).unwrap();
    c.send(&message(b"b"), now).unwrap();
    assert!(!c.is_ready_to_send(), "scene: the starting window is two");
    assert_eq!(c.take_outgoing().len(), 2);
    assert_eq!(c.on_proof(0), Some(first));
    assert!(c.is_ready_to_send(), "the proof freed a slot");
    assert_eq!(c.on_proof(0), None, "a repeated proof is spurious");
    assert_eq!(c.in_flight(), 1);
}

#[test]
fn an_oversized_stream_id_is_refused_before_the_window() {
    let mut c = LinkChannel::new(None, min_packet::LINK_MDU);
    let mut bad = message(b"x");
    bad.stream_id = min_packet::STREAM_ID_MAX + 1;
    assert!(matches!(
        c.send(&bad, Instant::now()),
        Err(LinkChannelError::Codec(_))
    ));
    assert_eq!(c.in_flight(), 0);
}

#[test]
fn a_resend_queues_the_same_frame_again() {
    let start = Instant::now();
    let mut c = LinkChannel::new(None, min_packet::LINK_MDU);
    c.send(&message(b"a"), start).unwrap();
    let sent = c.take_outgoing();
    let later = start + min_channel::PACKET_TIMEOUT_MAX;
    let events = c.tick(later);
    assert!(matches!(events.as_slice(), [ChannelEvent::Retried(_)]));
    assert_eq!(
        c.take_outgoing(),
        sent,
        "the same Envelope, sealed afresh later"
    );
}
