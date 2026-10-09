// SPDX-License-Identifier: Apache-2.0
//! Channel/Buffer codec cross-test — byte-exact against golden vectors from a REAL
//! python-rns 1.2.5. RNS step C2 slice S1.
//!
//! Vector source: `tests/interop/channel_vectors.json`, generated
//! `tests/interop/gen_channel_vectors.py` (`Envelope.pack` /
//! `StreamDataMessage.pack` transcribed from `RNS/Channel.py` /
//! `RNS/Buffer.py:84-85`).
//!
//! Project wire red line: self-consistent Rust tests are NOT sufficient —
//! authority = what the real python-rns emits (SEC-2 lesson). Covers
//! framing of both layers + integration (Envelope ⊃ StreamDataMessage =
//! Buffer-over-Channel wire). bz2 is NOT in S1 (Buffer layer S4).

use min_packet::channel::{ChannelCodecError, Envelope, StreamDataMessage, SMT_STREAM_DATA};
use serde_json::Value;

const VECTORS: &str = include_str!("../../../tests/interop/channel_vectors.json");

fn hexd(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(
        v[key]
            .as_str()
            .unwrap_or_else(|| panic!("hex string at {key}")),
    )
    .unwrap_or_else(|_| panic!("decode hex at {key}"))
}

#[test]
fn channel_golden_vectors_byte_exact() {
    let root: Value = serde_json::from_str(VECTORS).expect("parse channel_vectors.json");

    // (0) The system MSGTYPE constant locked against python.
    assert_eq!(
        root["smt_stream_data"].as_u64().expect("smt_stream_data"),
        SMT_STREAM_DATA as u64,
        "SMT_STREAM_DATA diverged from python-rns"
    );

    // (1) Envelope framing.
    let envs = root["envelope"].as_array().expect("envelope array");
    assert!(!envs.is_empty());
    for (idx, v) in envs.iter().enumerate() {
        let msgtype = v["msgtype"].as_u64().expect("msgtype") as u16;
        let sequence = v["sequence"].as_u64().expect("sequence") as u16;
        let data = hexd(v, "data_hex");
        let expected = hexd(v, "raw_hex");

        let env = Envelope {
            msgtype,
            sequence,
            data: data.clone(),
        };
        assert_eq!(
            hex::encode(env.to_bytes()),
            hex::encode(&expected),
            "envelope[{idx}] to_bytes mismatch (msgtype={msgtype:#06x} seq={sequence})"
        );

        let decoded = Envelope::from_bytes(&expected).expect("envelope decode");
        assert_eq!(
            decoded.msgtype, msgtype,
            "envelope[{idx}] msgtype roundtrip"
        );
        assert_eq!(
            decoded.sequence, sequence,
            "envelope[{idx}] sequence roundtrip"
        );
        assert_eq!(decoded.data, data, "envelope[{idx}] data roundtrip");
    }

    // (2) StreamDataMessage framing.
    let sdms = root["stream_data"].as_array().expect("stream_data array");
    assert!(!sdms.is_empty());
    for (idx, v) in sdms.iter().enumerate() {
        let stream_id = v["stream_id"].as_u64().expect("stream_id") as u16;
        let eof = v["eof"].as_bool().expect("eof");
        let compressed = v["compressed"].as_bool().expect("compressed");
        let data = hexd(v, "data_hex");
        let expected = hexd(v, "raw_hex");

        let m = StreamDataMessage {
            stream_id,
            eof,
            compressed,
            data: data.clone(),
        };
        assert_eq!(
            hex::encode(m.to_bytes().expect("sdm encode")),
            hex::encode(&expected),
            "stream_data[{idx}] to_bytes mismatch (id={stream_id} eof={eof} comp={compressed})"
        );

        let decoded = StreamDataMessage::from_bytes(&expected).expect("sdm decode");
        assert_eq!(decoded, m, "stream_data[{idx}] roundtrip");
    }

    // (3) Integration: Envelope(msgtype=SMT_STREAM_DATA) ⊃ StreamDataMessage.
    let integ = root["integration"].as_array().expect("integration array");
    assert!(!integ.is_empty());
    for (idx, v) in integ.iter().enumerate() {
        let sequence = v["sequence"].as_u64().expect("sequence") as u16;
        let stream_id = v["stream_id"].as_u64().expect("stream_id") as u16;
        let eof = v["eof"].as_bool().expect("eof");
        let compressed = v["compressed"].as_bool().expect("compressed");
        let inner_data = hexd(v, "inner_data_hex");
        let expected = hexd(v, "raw_hex");

        let sdm = StreamDataMessage {
            stream_id,
            eof,
            compressed,
            data: inner_data.clone(),
        };
        let env = Envelope {
            msgtype: SMT_STREAM_DATA,
            sequence,
            data: sdm.to_bytes().expect("inner sdm encode"),
        };
        assert_eq!(
            hex::encode(env.to_bytes()),
            hex::encode(&expected),
            "integration[{idx}] to_bytes mismatch"
        );

        // Full decode chain: unpack the Envelope, then the nested SDM.
        let denv = Envelope::from_bytes(&expected).expect("integ envelope decode");
        assert_eq!(denv.msgtype, SMT_STREAM_DATA, "integration[{idx}] msgtype");
        let dsdm = StreamDataMessage::from_bytes(&denv.data).expect("integ sdm decode");
        assert_eq!(dsdm.stream_id, stream_id, "integration[{idx}] stream_id");
        assert_eq!(dsdm.eof, eof, "integration[{idx}] eof");
        assert_eq!(dsdm.compressed, compressed, "integration[{idx}] compressed");
        assert_eq!(dsdm.data, inner_data, "integration[{idx}] inner data");
    }
}

/// Negative invariant on top of the golden: stream_id > 14 bits = error (mirror of the
/// python `ValueError` in `StreamDataMessage.__init__`), not a silent
/// corruption of wire bytes.
#[test]
fn stream_id_overflow_is_rejected() {
    let m = StreamDataMessage {
        stream_id: 0x4000,
        eof: false,
        compressed: false,
        data: vec![],
    };
    assert_eq!(
        m.to_bytes(),
        Err(ChannelCodecError::StreamIdTooLarge(0x4000))
    );
}
