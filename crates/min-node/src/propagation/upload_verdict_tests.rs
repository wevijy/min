// SPDX-License-Identifier: Apache-2.0
use super::*;

/// The numbers are checked against `LXMPeer.py:24-30` — not "some two free bytes".
#[test]
fn reject_codes_are_the_same_numbers_lxmf_uses() {
    assert_eq!(UploadReject::InvalidData.to_byte(), 0xF4);
    assert_eq!(UploadReject::InvalidStamp.to_byte(), 0xF5);
    assert_eq!(
        UploadReject::from_byte(0xF4),
        Some(UploadReject::InvalidData)
    );
    assert_eq!(
        UploadReject::from_byte(0xF5),
        Some(UploadReject::InvalidStamp)
    );
    // `ERROR_THROTTLED` (`0xF6`) is now ported — the mechanism created it
    // `PROP-NO-ADMISSION-NO-THROTTLE`.
    assert_eq!(UploadReject::Throttled.to_byte(), 0xF6);
    assert_eq!(UploadReject::from_byte(0xF6), Some(UploadReject::Throttled));
}

#[test]
fn verdict_body_is_version_then_code_and_round_trips() {
    assert_eq!(
        encode_upload_verdict(UploadVerdict::Rejected(UploadReject::InvalidStamp)),
        [0x01, 0xF5]
    );
    assert_eq!(
        decode_upload_verdict(&[0x01, 0xF5]),
        Some(UploadVerdict::Rejected(UploadReject::InvalidStamp))
    );
    assert_eq!(encode_upload_verdict(UploadVerdict::Accepted), [0x01, 0x01]);
    assert_eq!(
        decode_upload_verdict(&[0x01, 0x01]),
        Some(UploadVerdict::Accepted)
    );
    // A foreign version / foreign length / unknown code — we stay silent, we do not guess.
    assert_eq!(decode_upload_verdict(&[0x02, 0xF5]), None);
    assert_eq!(decode_upload_verdict(&[0x01, 0xF5, 0x00]), None);
    assert_eq!(decode_upload_verdict(&[0x01]), None);
    assert_eq!(decode_upload_verdict(&[0x01, 0x00]), None);
}

/// The accept code must not coincide with any code of the LXMF error table —
/// including `ERROR_THROTTLED` (`0xF6`), now ported. Without this arm
/// "accepted" and "held" would someday arrive as one byte.
#[test]
fn the_accept_code_cannot_collide_with_any_lxmf_error_code() {
    for err in [0xF4u8, 0xF5, 0xF6] {
        assert_ne!(
            PROP_VERDICT_ACCEPTED, err,
            "the accept code took the place of the LXMF error code"
        );
    }
    // `ERROR_THROTTLED` is now parsed as a refusal, not as "accepted".
    assert_eq!(
        UploadVerdict::from_byte(0xF6),
        Some(UploadVerdict::Rejected(UploadReject::Throttled)),
    );
    // Our own range is narrow (`0x01` accept, `0x02` queue full,
    // `0x03` not admitted), and a collision inside it would read as
    // "accepted" on a refusal. The list — all refusal variants; a new one must
    // fall under this arm.
    for reject in [
        UploadReject::QueueFull,
        UploadReject::NotAdmitted,
        UploadReject::InvalidData,
        UploadReject::InvalidStamp,
        UploadReject::Throttled,
    ] {
        assert_ne!(
            PROP_VERDICT_ACCEPTED,
            reject.to_byte(),
            "the accept code matched the refusal code {reject:?}"
        );
        assert_eq!(
            UploadVerdict::from_byte(reject.to_byte()),
            Some(UploadVerdict::Rejected(reject)),
            "a refusal code must be parsed as a refusal, not as an acceptance"
        );
    }
}

/// A control arm for the choice of the byte `0x12`: it must not coincide with any
/// context that `handlers::handle_incoming_link_data` parses —
/// otherwise the verdict would go into another demux branch.
#[test]
fn verdict_context_collides_with_nothing_the_link_dispatch_knows() {
    let known = [
        min_packet::CONTEXT_NONE,
        min_packet::CONTEXT_RATCHET,
        min_packet::CONTEXT_PQ_BUNDLE_REQ,
        min_packet::CONTEXT_KEEPALIVE,
        min_packet::CONTEXT_LINKCLOSE,
        min_packet::LRRTT_CONTEXT,
        min_packet::identify::LINKIDENTIFY_CONTEXT,
        min_packet::request::REQUEST_CONTEXT,
        min_packet::request::RESPONSE_CONTEXT,
        min_packet::channel::CHANNEL_CONTEXT,
    ];
    assert!(!known.contains(&PROPAGATION_VERDICT_CONTEXT));
    // The Resource range is parsed before the demux — by `is_resource_context`.
    assert!(!crate::resource_session::is_resource_context(
        PROPAGATION_VERDICT_CONTEXT
    ));
}

/// The packet must be readable by exactly the same `open_link` that its reader
/// the client uses — and in the opposite direction (the sender's `dir`).
#[test]
fn verdict_packet_opens_with_the_peers_directional_key() {
    let link_id = [0x7Au8; min_packet::LINK_ID_LEN];
    let dk = [0x5Cu8; 64];
    for verdict in [
        UploadVerdict::Rejected(UploadReject::InvalidStamp),
        UploadVerdict::Accepted,
    ] {
        let pkt =
            build_upload_verdict_packet(link_id, &dk, min_crypto::LINK_DIR_RESPONDER, verdict);
        assert_eq!(pkt.context, PROPAGATION_VERDICT_CONTEXT);
        let (_flags, plain) = min_crypto::open_link(
            &dk,
            &link_id,
            min_crypto::LINK_DIR_RESPONDER,
            pkt.context,
            &pkt.encrypted_token,
        )
        .expect("the client opens the verdict with the key of the same Link");
        assert_eq!(decode_upload_verdict(&plain), Some(verdict));
    }
}
