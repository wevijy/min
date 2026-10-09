// SPDX-License-Identifier: Apache-2.0
//! RES R1 wire red-line: Rust `min-packet::resource::ResourceAdvertisement`
//! `pack(segment)` must produce byte-for-byte the same umsgpack output as
//! `ResourceAdvertisement.pack` of the REAL python-rns 1.2.5
//! (`RNS/Resource.py:1333-1355`, vendored `umsgpack`), and `unpack`
//! round-trips the fields + flag bits.
//!
//! Keystone of the Resource codec: dict order `t,d,n,h,r,o,i,l,q,f,m`
//! (umsgpack packs `dict.items()` as is); int thresholds
//! fixint/cc/cd/ce/cf; bin8 `0xc4` (even empty ones); nil when `q=None`;
//! multi-segment hashmap slicing. Source — committed
//! `tests/interop/resource_vectors.json` (pattern as `channel_compat`,
//! `lrrtt_compat`, `buffer_compat`; another application of the wire red line —
//! SEC-2 lesson: self-consistent Rust tests are not enough).

use min_packet::resource::{
    compose_adv_flags, pack_resource_hmu, pack_resource_req, unpack_resource_hmu,
    unpack_resource_req, ResourceAdvertisement,
};
use serde_json::Value;

const V: &str = include_str!("../../../tests/interop/resource_vectors.json");

fn b(v: &Value, k: &str) -> Vec<u8> {
    hex::decode(v[k].as_str().unwrap()).unwrap()
}

#[test]
fn resource_adv_anchors_match_pinned_consts() {
    // Cross-check of the R0 anchors: python-rns derives them from Link.MDU=431.
    // A mismatch here = a wrong TOKEN_OVERHEAD/MDU pin (non-circular).
    let root: Value = serde_json::from_str(V).expect("resource_vectors.json parse");
    assert_eq!(root["hashmap_max_len"].as_u64().unwrap(), 74);
    assert_eq!(root["adv_overhead"].as_u64().unwrap(), 134);
    assert_eq!(root["collision_guard_size"].as_u64().unwrap(), 224);
    assert_eq!(min_packet::HASHMAP_MAX_LEN, 74);
    assert_eq!(min_packet::ADV_OVERHEAD, 134);
    assert_eq!(min_packet::COLLISION_GUARD_SIZE, 224);
}

#[test]
fn resource_adv_wire_golden_byte_exact() {
    let root: Value = serde_json::from_str(V).expect("resource_vectors.json parse");
    let vectors = root["wire"].as_array().expect("wire array");
    assert!(
        !vectors.is_empty(),
        "пустой golden — генератор не отработал"
    );

    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let q = v["q_hex"].as_str().map(|s| hex::decode(s).unwrap());
        let adv = ResourceAdvertisement {
            t: v["t"].as_u64().unwrap(),
            d: v["d"].as_u64().unwrap(),
            n: v["n"].as_u64().unwrap(),
            h: b(v, "h_hex"),
            r: b(v, "r_hex"),
            o: b(v, "o_hex"),
            i: v["i"].as_u64().unwrap(),
            l: v["l"].as_u64().unwrap(),
            q,
            f: v["f"].as_u64().unwrap() as u8,
            m: b(v, "m_hex"),
        };
        let segment = v["segment"].as_u64().unwrap() as usize;
        let got = adv.pack(segment);
        let golden = b(v, "raw_hex");
        assert_eq!(
            hex::encode(&got),
            hex::encode(&golden),
            "vector '{name}' (seg={segment}): pack НЕ byte-exact vs python-rns"
        );

        // unpack(golden): n=full, m=segment slice. Scalars/bytes
        // round-trip; the m-slice is checked by a strong re-pack where the
        // segment does not split (segment 0 ∧ n ≤ HASHMAP_MAX_LEN) — then
        // `unpack(golden).pack(0) == golden` (non-circular vs python).
        let back = ResourceAdvertisement::unpack(&golden).expect("unpack golden");
        assert_eq!(back.t, adv.t, "{name}: t");
        assert_eq!(back.d, adv.d, "{name}: d");
        assert_eq!(back.n, adv.n, "{name}: n");
        assert_eq!(back.h, adv.h, "{name}: h");
        assert_eq!(back.r, adv.r, "{name}: r");
        assert_eq!(back.o, adv.o, "{name}: o");
        assert_eq!(back.i, adv.i, "{name}: i");
        assert_eq!(back.l, adv.l, "{name}: l");
        assert_eq!(back.q, adv.q, "{name}: q");
        assert_eq!(back.f, adv.f, "{name}: f");
        if segment == 0 && back.n as usize <= min_packet::HASHMAP_MAX_LEN {
            assert_eq!(
                hex::encode(back.pack(0)),
                hex::encode(&golden),
                "{name}: unpack→pack(0) НЕ восстановил golden"
            );
        } else {
            // Multi-segment: m = exactly the slice of this segment.
            let hml = min_packet::HASHMAP_MAX_LEN;
            let start = segment * hml;
            let end = ((segment + 1) * hml).min(back.n as usize);
            let expect_len = end.saturating_sub(start) * min_packet::MAPHASH_LEN;
            assert_eq!(back.m.len(), expect_len, "{name}: сегмент m-срез длина");
        }
    }
}

#[test]
fn resource_adv_flags_golden_byte_exact() {
    let root: Value = serde_json::from_str(V).expect("resource_vectors.json parse");
    let vectors = root["flags"].as_array().expect("flags array");
    assert!(!vectors.is_empty());

    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let inp = &v["in"];
        let e = inp["e"].as_bool().unwrap();
        let c = inp["c"].as_bool().unwrap();
        let s = inp["s"].as_bool().unwrap();
        let x = inp["x"].as_bool().unwrap();
        let req_id = inp["request_id_hex"]
            .as_str()
            .map(|h| hex::decode(h).unwrap());
        let is_response = inp["is_response"].as_bool().unwrap();

        // Derivation of u/p from request_id+is_response (`Resource.py:1298-1304`).
        let (u, p) = match (&req_id, is_response) {
            (None, _) => (false, false),
            (Some(_), false) => (true, false),
            (Some(_), true) => (false, true),
        };
        let f = compose_adv_flags(e, c, s, u, p, x);
        assert_eq!(
            f as u64,
            v["f"].as_u64().unwrap(),
            "vector '{name}': flag-byte composition НЕ совпал с python-rns"
        );
        assert_eq!(u, v["u"].as_bool().unwrap(), "{name}: u-derive");
        assert_eq!(p, v["p"].as_bool().unwrap(), "{name}: p-derive");

        // Reconstruct the adv from the known fields of the generator (flag_vec):
        // size=123, total_size=456, n=2, hash=[0xAA;32], r=01020304,
        // o=[0xBB;32], m=range(8), i=1, l=1, q=request_id.
        let adv = ResourceAdvertisement {
            t: 123,
            d: 456,
            n: 2,
            h: vec![0xAA; 32],
            r: vec![0x01, 0x02, 0x03, 0x04],
            o: vec![0xBB; 32],
            i: 1,
            l: 1,
            q: req_id.clone(),
            f,
            m: (0u8..8).collect(),
        };
        let got = adv.pack(0);
        assert_eq!(
            hex::encode(&got),
            v["raw_hex"].as_str().unwrap(),
            "vector '{name}': pack НЕ byte-exact vs python-rns"
        );

        // unpack check against the python side (e/c/s/u/p/x from f).
        let back = ResourceAdvertisement::unpack(&got).expect("unpack");
        let up = &v["unpack"];
        assert_eq!(back.t, up["t"].as_u64().unwrap(), "{name}: ut");
        assert_eq!(back.f as u64, up["f"].as_u64().unwrap(), "{name}: uf");
        assert_eq!(
            back.q.as_ref().map(hex::encode),
            up["q_hex"].as_str().map(str::to_string),
            "{name}: uq"
        );
        let (be, bc, bs, bu, bp, bx) = back.flags();
        assert_eq!(be, up["e"].as_bool().unwrap(), "{name}: ue");
        assert_eq!(bc, up["c"].as_bool().unwrap(), "{name}: uc");
        assert_eq!(bs, up["s"].as_bool().unwrap(), "{name}: us");
        assert_eq!(bu, up["u"].as_bool().unwrap(), "{name}: uu");
        assert_eq!(bp, up["p"].as_bool().unwrap(), "{name}: up");
        assert_eq!(bx, up["x"].as_bool().unwrap(), "{name}: ux");
    }
}

#[test]
fn resource_req_golden_byte_exact() {
    let root: Value = serde_json::from_str(V).expect("parse");
    for v in root["req"].as_array().expect("req array") {
        let name = v["name"].as_str().unwrap();
        let exhausted = v["exhausted"].as_u64().unwrap() as u8;
        let lmh_vec = v["last_map_hash_hex"]
            .as_str()
            .map(|s| hex::decode(s).unwrap());
        let lmh: Option<[u8; 4]> = lmh_vec.as_ref().map(|x| {
            let mut a = [0u8; 4];
            a.copy_from_slice(x);
            a
        });
        let hash = b(v, "hash_hex");
        let requested = b(v, "requested_hex");
        let got = pack_resource_req(exhausted, lmh.as_ref(), &hash, &requested);
        assert_eq!(
            hex::encode(&got),
            v["raw_hex"].as_str().unwrap(),
            "req '{name}': pack НЕ byte-exact vs python-rns"
        );
        let r = unpack_resource_req(&got).expect("unpack req");
        assert_eq!(
            r.wants_more_hashmap,
            exhausted == 0xFF,
            "{name}: wants_more"
        );
        assert_eq!(r.last_map_hash, lmh, "{name}: last_map_hash");
        assert_eq!(r.hash, hash, "{name}: hash");
        assert_eq!(r.requested_hashes, requested, "{name}: requested");
    }
}

#[test]
fn resource_hmu_golden_byte_exact() {
    let root: Value = serde_json::from_str(V).expect("parse");
    for v in root["hmu"].as_array().expect("hmu array") {
        let name = v["name"].as_str().unwrap();
        let hash = b(v, "hash_hex");
        let segment = v["segment"].as_u64().unwrap();
        let hashmap = b(v, "hashmap_hex");
        let got = pack_resource_hmu(&hash, segment, &hashmap);
        assert_eq!(
            hex::encode(&got),
            v["raw_hex"].as_str().unwrap(),
            "hmu '{name}': pack НЕ byte-exact vs python-rns umsgpack"
        );
        let (bh, bseg, bhm) = unpack_resource_hmu(&got).expect("unpack hmu");
        assert_eq!(bh, hash, "{name}: hash");
        assert_eq!(bseg, segment, "{name}: segment");
        assert_eq!(bhm, hashmap, "{name}: hashmap");
    }
}
