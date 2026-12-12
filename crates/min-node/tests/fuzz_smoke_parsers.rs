// SPDX-License-Identifier: Apache-2.0
//! Deterministic fuzz smoke over every public parser that reads bytes from a
//! peer or from a file another device wrote.
//!
//! Not coverage-guided fuzzing: a fixed-seed xorshift generator feeds each
//! parser random buffers, a length sweep around the usual boundaries, and
//! mutations of valid encodings where a public encoder exists. The only
//! verdict is "no panic"; a parser may accept or reject anything it likes.
//! A panic here is a one-packet crash of the node loop, so a failure is a
//! finding, not a flaky test.
//!
//! The arms report how many inputs each parser saw, so a green run says what
//! was executed rather than only that nothing broke.

use std::panic::{catch_unwind, AssertUnwindSafe};

use min_crypto::LINK_SESSION_BASE_LEN;
use min_identity::PrivateIdentity;
use min_lxmf::{CatchupMessage, GroupCatchup, GroupNack};
use min_packet::channel::{Envelope, StreamDataMessage};
use min_packet::request::{Request, Response};
use min_packet::resource::{pack_resource_hmu, pack_resource_req, ResourceAdvertisement};

/// Inputs per parser in the random phase.
const RANDOM_INPUTS: usize = 20_000;
/// Mutations per seed in the mutation phase.
const MUTATIONS_PER_SEED: usize = 8_000;
/// Upper bound of the length sweep and of random buffers: above the RNS MTU
/// (500) and the larger single-packet LXMF caps.
const MAX_LEN: usize = 1_400;

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    /// Biased byte: the values parsers branch on (zero, all-ones, HDLC
    /// flag and escape, msgpack markers) come up far more often than 1/256.
    fn byte(&mut self) -> u8 {
        const INTERESTING: [u8; 12] = [
            0x00, 0x01, 0x02, 0x7e, 0x7d, 0x7f, 0x80, 0xc0, 0xc4, 0xcb, 0xdc, 0xff,
        ];
        if self.below(4) == 0 {
            INTERESTING[self.below(INTERESTING.len())]
        } else {
            self.next() as u8
        }
    }

    fn buffer(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.byte()).collect()
    }

    fn length(&mut self) -> usize {
        // Half the draws are short, where header checks live.
        if self.below(2) == 0 {
            self.below(80)
        } else {
            self.below(MAX_LEN + 1)
        }
    }
}

fn mutate(rng: &mut XorShift, seed: &[u8]) -> Vec<u8> {
    let mut out = seed.to_vec();
    for _ in 0..=rng.below(4) {
        match rng.below(7) {
            0 if !out.is_empty() => {
                let i = rng.below(out.len());
                out[i] ^= 1 << rng.below(8);
            }
            1 if !out.is_empty() => {
                let i = rng.below(out.len());
                out[i] = rng.byte();
            }
            2 if !out.is_empty() => {
                let cut = rng.below(out.len());
                out.truncate(cut);
            }
            3 => {
                let extra = rng.below(64);
                let tail = rng.buffer(extra);
                out.extend_from_slice(&tail);
            }
            4 if out.len() > 1 => {
                let a = rng.below(out.len());
                let b = a + rng.below(out.len() - a);
                let slice = out[a..b].to_vec();
                let at = rng.below(out.len());
                out.splice(at..at, slice);
            }
            5 if !out.is_empty() => {
                let a = rng.below(out.len());
                let b = a + rng.below(out.len() - a);
                out.drain(a..b);
            }
            _ => {
                // Overwrite a big-endian length-like field with an extreme.
                if out.len() >= 2 {
                    let i = rng.below(out.len() - 1);
                    let v = [0x0000u16, 0x00ff, 0x7fff, 0xffff][rng.below(4)];
                    out[i..i + 2].copy_from_slice(&v.to_be_bytes());
                }
            }
        }
    }
    out
}

type Parser = (&'static str, fn(&[u8]));

fn parsers() -> Vec<Parser> {
    fn link_base() -> [u8; LINK_SESSION_BASE_LEN] {
        [0x33; LINK_SESSION_BASE_LEN]
    }
    vec![
        ("packet::AnnouncePacket", |b| {
            let _ = min_packet::AnnouncePacket::from_bytes(b);
        }),
        ("packet::DataPacket", |b| {
            let _ = min_packet::DataPacket::from_bytes(b);
        }),
        ("packet::ProofPacket", |b| {
            let _ = min_packet::ProofPacket::from_bytes(b);
        }),
        ("packet::LinkRequest", |b| {
            let _ = min_packet::LinkRequest::from_bytes(b);
        }),
        ("packet::LinkProof", |b| {
            let _ = min_packet::LinkProof::from_bytes(b);
        }),
        ("packet::PathRequest", |b| {
            let _ = min_packet::path::PathRequest::from_bytes(b);
        }),
        ("packet::IdentifyProof", |b| {
            let _ = min_packet::IdentifyProof::unpack(b);
        }),
        ("packet::Envelope", |b| {
            let _ = Envelope::from_bytes(b);
        }),
        ("packet::StreamDataMessage", |b| {
            let _ = StreamDataMessage::from_bytes(b);
        }),
        ("packet::Request", |b| {
            let _ = Request::unpack(b);
        }),
        ("packet::Response", |b| {
            let _ = Response::unpack(b);
        }),
        ("packet::ResourceAdvertisement", |b| {
            let _ = ResourceAdvertisement::unpack(b);
        }),
        ("packet::unpack_resource_req", |b| {
            let _ = min_packet::resource::unpack_resource_req(b);
        }),
        ("packet::unpack_resource_hmu", |b| {
            let _ = min_packet::resource::unpack_resource_hmu(b);
        }),
        ("packet::decode_rtt", |b| {
            let _ = min_packet::decode_rtt(b);
        }),
        ("packet::hdlc_decode_frame", |b| {
            let _ = min_packet::hdlc::hdlc_decode_frame(b);
        }),
        ("packet::drain_hdlc_frames", |b| {
            let mut rx = b.to_vec();
            let _ = min_packet::hdlc::drain_hdlc_frames(&mut rx);
        }),
        ("packet::split_hdlc_frames_consumed", |b| {
            let _ = min_packet::hdlc::split_hdlc_frames_consumed(b);
        }),
        ("lxmf::parse", |b| {
            let _ = min_lxmf::parse(b);
        }),
        ("lxmf::parse_carried", |b| {
            let _ = min_lxmf::parse_carried(b);
        }),
        ("lxmf::GroupCatchup", |b| {
            let _ = GroupCatchup::parse(b);
        }),
        ("lxmf::GroupNack", |b| {
            let _ = GroupNack::parse(b);
        }),
        ("identity::PublicIdentity", |b| {
            let _ = min_identity::PublicIdentity::from_bytes(b);
        }),
        ("crypto::parse_envelope_outer", |b| {
            let _ = min_crypto::propagation::parse_envelope_outer(b);
        }),
        ("crypto::open_link", |b| {
            let _ = min_crypto::link::open_link(
                &link_base(),
                &[0x44; 16],
                0,
                min_packet::CONTEXT_NONE,
                b,
            );
        }),
        ("crypto::aead::open", |b| {
            let _ = min_crypto::aead::open(&[0x55; 32], b"ctx", b);
        }),
        ("crypto::at_rest::unseal", |b| {
            let _ = min_crypto::at_rest::unseal(b, &[0x66; 32], b"d", b"p");
        }),
        ("ratchet::parse_m1", |b| {
            let _ = min_ratchet::link_upgrade::parse_m1(b);
        }),
        ("ratchet::parse_announce", |b| {
            let _ = min_ratchet::link_upgrade::parse_announce(b);
        }),
        ("ratchet::parse_announce_ack", |b| {
            let _ = min_ratchet::link_upgrade::parse_announce_ack(b);
        }),
        ("ratchet::PqBundlePartA", |b| {
            let _ = min_ratchet::pq_bundle::PqBundlePartA::from_bytes(b);
        }),
        ("ratchet::PqBundlePartB", |b| {
            let _ = min_ratchet::pq_bundle::PqBundlePartB::from_bytes(b);
        }),
        ("ratchet::PqBundleCached", |b| {
            let _ = min_ratchet::pq_bundle::PqBundleCached::from_bytes(b);
        }),
        ("ratchet::decode_bundle_busy", |b| {
            let _ = min_ratchet::pq_bundle::decode_bundle_busy(b);
        }),
        ("ratchet::decode_split_bundle_request", |b| {
            let _ = min_ratchet::pq_bundle::decode_split_bundle_request(b);
        }),
        ("ratchet::parse_offline_envelope", |b| {
            let _ = min_ratchet::offline_envelope::parse_offline_envelope(b);
        }),
        ("ratchet::InitiatorBundle", |b| {
            let _ = min_ratchet::pqxdh::InitiatorBundle::from_wire_bytes(b);
        }),
        ("ratchet::ResponderResponse", |b| {
            let _ = min_ratchet::pqxdh::ResponderResponse::from_wire_bytes(b);
        }),
        ("ratchet::OwnerBinding", |b| {
            let _ = min_ratchet::owner_binding::OwnerBinding::decode(b);
        }),
        ("ratchet::role_registry::Registry", |b| {
            let _ = min_ratchet::role_registry::Registry::decode(b);
        }),
        ("ratchet::PairRegistry", |b| {
            let _ = min_ratchet::pair_registry::PairRegistry::from_bytes(b);
        }),
        ("ratchet::OfflinePrekeyStore", |b| {
            let _ = min_ratchet::prekey_rotation::OfflinePrekeyStore::from_bytes(b);
        }),
    ]
}

/// Valid encodings from public encoders, mutated in the second phase.
fn seeds() -> Vec<Vec<u8>> {
    let alice = PrivateIdentity::generate();
    let mut seeds = vec![
        min_lxmf::build_with_fields(
            &alice,
            [0x11; min_lxmf::DESTINATION_LEN],
            1.0e9,
            b"hello",
            Some(60),
            Some("q"),
        ),
        Request {
            time_s: 1.0e9,
            path_hash: [0x22; 16],
            data: Some(vec![0x01; 40]),
        }
        .pack(),
        Response {
            request_id: [0x23; 16],
            response: Some(vec![0x02; 40]),
        }
        .pack(),
        Envelope {
            msgtype: 0xabcd,
            sequence: 7,
            data: vec![0x03; 60],
        }
        .to_bytes(),
        StreamDataMessage {
            stream_id: 3,
            eof: true,
            compressed: false,
            data: vec![0x04; 60],
        }
        .to_bytes()
        .expect("stream data encodes"),
        GroupNack {
            group_id: vec![0x05; 16],
            hashes: vec![[0x06; min_lxmf::GROUP_MSG_HASH_LEN]; 3],
        }
        .encode()
        .expect("nack encodes"),
        GroupCatchup {
            group_id: vec![0x07; 16],
            messages: vec![CatchupMessage {
                msg_ts_ms: 1_700_000_000_000,
                body: vec![0x08; 30],
            }],
        }
        .encode()
        .expect("catchup encodes"),
        ResourceAdvertisement {
            t: 4096,
            d: 4096,
            n: 9,
            h: vec![0x09; 32],
            r: vec![0x0a; 4],
            o: vec![0x0b; 32],
            i: 1,
            l: 1,
            q: None,
            f: 0x01,
            m: vec![0x0c; 36],
        }
        .pack(0),
        pack_resource_req(0, None, &[0x0d; 32], &[0x0e; 8]),
        pack_resource_hmu(&[0x0f; 32], 1, &[0x10; 16]),
        min_ratchet::link_upgrade::encode_announce(1200),
        min_ratchet::link_upgrade::encode_announce_ack(1200),
        alice.public().to_bytes().to_vec(),
    ];
    let hdlc = min_packet::hdlc::hdlc_encode(&seeds[0]);
    seeds.push(hdlc);
    seeds
}

#[test]
fn wire_parsers_do_not_panic() {
    let parsers = parsers();
    let seeds = seeds();
    let mut rng = XorShift(0x9e37_79b9_7f4a_7c15);
    let mut panics: Vec<String> = Vec::new();
    let mut executed = 0usize;

    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    for (name, parse) in &parsers {
        let mut run = |input: &[u8]| {
            executed += 1;
            if catch_unwind(AssertUnwindSafe(|| parse(input))).is_err() && panics.len() < 20 {
                panics.push(format!("{name}: {}", hex::encode(input)));
            }
        };
        for len in 0..=MAX_LEN {
            run(&vec![0x00; len]);
            run(&vec![0xff; len]);
        }
        for _ in 0..RANDOM_INPUTS {
            let len = rng.length();
            let input = rng.buffer(len);
            run(&input);
        }
        for seed in &seeds {
            for _ in 0..MUTATIONS_PER_SEED {
                let input = mutate(&mut rng, seed);
                run(&input);
            }
        }
    }
    std::panic::set_hook(prev_hook);

    let per_parser = 2 * (MAX_LEN + 1) + RANDOM_INPUTS + seeds.len() * MUTATIONS_PER_SEED;
    assert_eq!(
        executed,
        parsers.len() * per_parser,
        "every arm ran in full"
    );
    assert!(panics.is_empty(), "parser panics:\n{}", panics.join("\n"));
}
