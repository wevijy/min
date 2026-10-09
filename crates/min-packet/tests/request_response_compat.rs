// SPDX-License-Identifier: Apache-2.0
//! G8 REQUEST/RESPONSE payload cross-test — byte-exact against golden from a
//! REAL python-rns 1.2.5. RNS step 6.5 G8 (gap-G8; closes
//! PROP-WIRE-COMPAT — interop with Sideband/Columba propagation nodes).
//!
//! Source: `tests/interop/request_response_vectors.json`, generated
//! `tests/interop/gen_request_response_vectors.py` (RNS Link.request/response).
//! Project wire red line: authority = the real python-rns
//! (pattern of Channel/LRRTT/Resource/IDENTIFY).

use min_packet::request::{
    truncated_hash, Request, Response, REQUEST_CONTEXT, RESPONSE_CONTEXT, TRUNCATED_HASH_LEN,
};
use serde_json::Value;

const VECTORS: &str = include_str!("../../../tests/interop/request_response_vectors.json");

fn parse_hex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

#[test]
fn request_response_contexts_locked() {
    let root: Value = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(
        root["request_context"].as_u64().unwrap(),
        REQUEST_CONTEXT as u64,
    );
    assert_eq!(
        root["response_context"].as_u64().unwrap(),
        RESPONSE_CONTEXT as u64,
    );
    assert_eq!(
        root["truncated_hash_len"].as_u64().unwrap(),
        TRUNCATED_HASH_LEN as u64,
    );
}

#[test]
fn request_golden_vectors_byte_exact() {
    let root: Value = serde_json::from_str(VECTORS).expect("parse vectors");
    let vectors = root["request_vectors"].as_array().expect("request_vectors");
    assert!(!vectors.is_empty());

    for (idx, v) in vectors.iter().enumerate() {
        let label = v["label"].as_str().unwrap_or("?");
        let time_s = v["time_s"].as_f64().unwrap();
        let path = v["path"].as_str().unwrap();
        let path_hash_expected = parse_hex(v["path_hash_hex"].as_str().unwrap());
        let request_id_expected = parse_hex(v["request_id_hex"].as_str().unwrap());
        let data_kind = v["data_kind"].as_str().unwrap();
        let data: Option<Vec<u8>> = match data_kind {
            "nil" => None,
            "bin" => Some(parse_hex(v["data_hex"].as_str().unwrap())),
            other => panic!("unknown data_kind {other}"),
        };
        let packed_expected = parse_hex(v["packed_hex"].as_str().unwrap());

        // (1) truncated_hash(path) byte-exact with python-rns Identity.truncated_hash.
        let path_hash_computed = truncated_hash(path.as_bytes());
        assert_eq!(
            hex::encode(path_hash_computed),
            hex::encode(&path_hash_expected),
            "vec[{idx}={label}] truncated_hash(path) mismatch"
        );

        // (2) Build Request → pack byte-exact with python umsgpack.packb.
        let path_hash: [u8; TRUNCATED_HASH_LEN] = path_hash_expected.try_into().unwrap();
        let req = Request {
            time_s,
            path_hash,
            data: data.clone(),
        };
        let packed = req.pack();
        assert_eq!(
            hex::encode(&packed),
            hex::encode(&packed_expected),
            "vec[{idx}={label}] pack mismatch"
        );

        // (3) request_id = truncated_hash(packed_request).
        let request_id = truncated_hash(&packed_expected);
        assert_eq!(
            hex::encode(request_id),
            hex::encode(&request_id_expected),
            "vec[{idx}={label}] request_id mismatch"
        );

        // (4) Unpack roundtrip.
        let back = Request::unpack(&packed_expected).expect("unpack golden");
        assert_eq!(back, req);
    }
}

#[test]
fn response_golden_vectors_byte_exact() {
    let root: Value = serde_json::from_str(VECTORS).expect("parse vectors");
    let vectors = root["response_vectors"]
        .as_array()
        .expect("response_vectors");
    assert!(!vectors.is_empty());

    for (idx, v) in vectors.iter().enumerate() {
        let label = v["label"].as_str().unwrap_or("?");
        let request_id_vec = parse_hex(v["request_id_hex"].as_str().unwrap());
        let request_id: [u8; TRUNCATED_HASH_LEN] = request_id_vec.try_into().unwrap();
        let response_kind = v["response_kind"].as_str().unwrap();
        let response: Option<Vec<u8>> = match response_kind {
            "nil" => None,
            "bin" => Some(parse_hex(v["response_hex"].as_str().unwrap())),
            other => panic!("unknown response_kind {other}"),
        };
        let packed_expected = parse_hex(v["packed_hex"].as_str().unwrap());

        let resp = Response {
            request_id,
            response: response.clone(),
        };
        let packed = resp.pack();
        assert_eq!(
            hex::encode(&packed),
            hex::encode(&packed_expected),
            "vec[{idx}={label}] pack mismatch"
        );

        let back = Response::unpack(&packed_expected).expect("unpack golden");
        assert_eq!(back, resp);
    }
}
