// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::consts::{AUTO_COMPRESS_MAX_SIZE, MAX_EFFICIENT_SIZE};
use min_packet::resource::compose_adv_flags;

/// Build adv + parts for plaintext (identity "encryption"),
/// without compression. A small `sdu` → several parts.
fn make_plain(payload: &[u8], sdu: usize) -> (ResourceAdvertisement, Vec<Vec<u8>>) {
    let random_hash = vec![0x01, 0x02, 0x03, 0x04];
    // sender: data = random_hash[:4] + payload (no compress, no enc)
    let mut stream = random_hash.clone();
    stream.extend_from_slice(payload);
    // resource.hash = full_hash(payload + random_hash)  (data before the
    // random prefix/encryption = the original payload; see R3).
    let rhash = resource_hash(payload, &random_hash);
    let total_parts = stream.len().div_ceil(sdu);
    let mut parts = Vec::new();
    let mut hashmap = Vec::new();
    for i in 0..total_parts {
        let chunk = stream[i * sdu..((i + 1) * sdu).min(stream.len())].to_vec();
        hashmap.extend_from_slice(&map_hash(&chunk, &random_hash));
        parts.push(chunk);
    }
    let adv = ResourceAdvertisement {
        t: stream.len() as u64,
        d: payload.len() as u64,
        n: total_parts as u64,
        h: rhash.to_vec(),
        r: random_hash,
        o: rhash.to_vec(),
        i: 1,
        l: 1,
        q: None,
        f: compose_adv_flags(false, false, false, false, false, false),
        m: hashmap,
    };
    (adv, parts)
}

#[test]
fn receiver_full_path_no_enc_no_compress() {
    let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
    let sdu = 128;
    let (adv, parts) = make_plain(&payload, sdu);
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();

    // the hashmap fits in one adv (n < HASHMAP_MAX_LEN) — REQ is ready.
    let req = rx.take_request().expect("first request");
    assert_eq!(req[0], HASHMAP_IS_NOT_EXHAUSTED);

    // Feed the parts (in order) until ReadyToAssemble.
    let mut outcome = PartOutcome::InFlight;
    for p in &parts {
        outcome = rx.on_part(p);
    }
    assert_eq!(outcome, PartOutcome::ReadyToAssemble);
    assert_eq!(rx.progress(), 1.0);

    match rx.assemble(|s| Some(s.to_vec())).unwrap() {
        AssembleOutcome::Complete(a) => {
            assert_eq!(a.data, payload, "round-trip payload");
            assert_eq!(a.metadata, None);
            assert_eq!(a.proof_payload.len(), 64);
            assert_eq!(&a.proof_payload[..32], adv.h.as_slice());
        }
        AssembleOutcome::Corrupt => panic!("must assemble"),
    }
}

#[test]
fn receiver_corrupt_on_wrong_hash() {
    let payload = b"corrupt me".to_vec();
    let sdu = 64;
    let (mut adv, parts) = make_plain(&payload, sdu);
    adv.h = vec![0xFF; 32]; //         adv.h = vec![0xFF; 32]; // a forged hash
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    for p in &parts {
        rx.on_part(p);
    }
    assert_eq!(
        rx.assemble(|s| Some(s.to_vec())).unwrap(),
        AssembleOutcome::Corrupt
    );
}

#[test]
fn receiver_compressed_path_roundtrip() {
    let payload: Vec<u8> = (0..3000u32).map(|x| (x % 17) as u8).collect();
    let random_hash = vec![0x09, 0x08, 0x07, 0x06];
    // sender: stream = random_hash[:4] + zstd(payload) (S7 cutover)
    let (compressed, was_compressed) = crate::compress::auto_compress(&payload);
    assert!(was_compressed, "a periodic payload compresses");
    let mut stream = random_hash.clone();
    stream.extend_from_slice(&compressed);
    let rhash = resource_hash(&payload, &random_hash);

    let sdu = 200;
    let total = stream.len().div_ceil(sdu);
    let mut parts = Vec::new();
    let mut hm = Vec::new();
    for i in 0..total {
        let ch = stream[i * sdu..((i + 1) * sdu).min(stream.len())].to_vec();
        hm.extend_from_slice(&map_hash(&ch, &random_hash));
        parts.push(ch);
    }
    let adv = ResourceAdvertisement {
        t: stream.len() as u64,
        d: payload.len() as u64,
        n: total as u64,
        h: rhash.to_vec(),
        r: random_hash,
        o: rhash.to_vec(),
        i: 1,
        l: 1,
        q: None,
        f: compose_adv_flags(false, true, false, false, false, false), // compressed
        m: hm,
    };
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    for p in &parts {
        rx.on_part(p);
    }
    match rx.assemble(|s| Some(s.to_vec())).unwrap() {
        AssembleOutcome::Complete(a) => assert_eq!(a.data, payload),
        AssembleOutcome::Corrupt => panic!("compressed round-trip must assemble"),
    }
}

/// S7: sender-side `auto_compress` and receiver-side `decompress_bombguarded`
/// are symmetric (one zstd algorithm) — the sender compressed, the receiver restored.
#[test]
fn sender_compress_then_receiver_decompress_symmetric() {
    let payload: Vec<u8> = (0..5000u32).map(|x| (x % 13) as u8).collect();
    let (stream, compressed) = crate::compress::auto_compress(&payload);
    assert!(compressed, "a repeated zstd payload will compress");
    let restored = decompress_bombguarded(&stream, AUTO_COMPRESS_MAX_SIZE).unwrap();
    assert_eq!(restored, payload, "round-trip auto_compress→decompress");
}

/// A streamed frame (no content size in the header) with the widest window
/// the receiver admits: the attacker's best frame that passes the window cap,
/// so a bomb built from it reaches the output limit.
fn frame_within_window_cap(plain: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 19).unwrap();
    enc.window_log(crate::consts::RESOURCE_WINDOW_LOG_MAX)
        .unwrap();
    enc.write_all(plain).unwrap();
    enc.finish().unwrap()
}

/// Build a scene "compressed resource with a LYING `adv.d`": the stream honestly
/// decompresses into `plain`, but `declared_d` is declared.
fn make_compressed_with_declared_d(
    plain: &[u8],
    declared_d: u64,
    sdu: usize,
) -> (ResourceAdvertisement, Vec<Vec<u8>>) {
    let random_hash = vec![0x11, 0x22, 0x33, 0x44];
    let compressed = frame_within_window_cap(plain);
    let mut stream = random_hash.clone();
    stream.extend_from_slice(&compressed);
    let rhash = resource_hash(plain, &random_hash);
    let total = stream.len().div_ceil(sdu);
    let mut parts = Vec::new();
    let mut hm = Vec::new();
    for i in 0..total {
        let ch = stream[i * sdu..((i + 1) * sdu).min(stream.len())].to_vec();
        hm.extend_from_slice(&map_hash(&ch, &random_hash));
        parts.push(ch);
    }
    let adv = ResourceAdvertisement {
        t: stream.len() as u64,
        d: declared_d,
        n: total as u64,
        h: rhash.to_vec(),
        r: random_hash,
        o: rhash.to_vec(),
        i: 1,
        l: 1,
        q: None,
        f: compose_adv_flags(false, true, false, false, false, false), // compressed
        m: hm,
    };
    (adv, parts)
}

/// `RES-DECOMPRESS-CEILING-IGNORES-DECLARED-SIZE`: the decompression ceiling
/// is computed from the DECLARED size, not from a sender-side constant.
///
/// The scene must tell the two ceilings apart, otherwise the test guards nothing:
/// the control arm runs the same stream at the old
/// [`AUTO_COMPRESS_MAX_SIZE`] and requires that it unfolds IN FULL.
#[test]
fn the_declared_size_bounds_the_decompression_ceiling() {
    // A value from the backlog measurement: declared 8 213 B.
    const DECLARED: usize = 8_213;
    const BOMB_PLAIN: usize = 4 * 1024 * 1024;
    let bomb = frame_within_window_cap(&vec![0u8; BOMB_PLAIN]);
    assert!(
        bomb.len() <= DECLARED,
        "the bomb must fit into the declared {DECLARED} B, otherwise the scene is different"
    );

    // With the fix: ceiling = min(d, MAX_EFFICIENT_SIZE) + slack ⇒ the guard fires.
    assert_eq!(
        decompress_bombguarded(&bomb, decompress_ceiling(DECLARED)),
        Err(ReceiverError::DecompressionBomb),
        "the ceiling from the declared size must reject the bomb"
    );

    // Control arm — the old ceiling (a sender-side constant).
    let unguarded = decompress_bombguarded(&bomb, AUTO_COMPRESS_MAX_SIZE)
        .expect("the previous ceiling let it through");
    assert_eq!(unguarded.len(), BOMB_PLAIN);
    assert!(
        unguarded.len() / DECLARED > 500,
        "amplification of the previous ceiling: {} of declared {DECLARED}",
        unguarded.len()
    );

    // The second arm of the ceiling: `d` is also from the adversary, and without a clamp
    // "the ceiling from the declared size" would again be unbounded.
    assert_eq!(
        decompress_ceiling(usize::MAX),
        crate::consts::MAX_EFFICIENT_SIZE + crate::consts::DECOMPRESS_CEILING_SLACK
    );
}

/// The same ceiling, but via the production path `accept → on_part → assemble`:
/// proves it is ENABLED in the assembly, not merely declared in `consts`.
#[test]
fn a_bomb_declared_small_is_refused_by_assemble() {
    const DECLARED: u64 = 8_213;
    let plain = vec![0u8; 4 * 1024 * 1024];
    let sdu = 200;

    let (adv, parts) = make_compressed_with_declared_d(&plain, DECLARED, sdu);
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    let mut fed = 0usize;
    for p in &parts {
        rx.on_part(p);
        fed += 1;
    }
    assert_eq!(fed, parts.len(), "execution note: all parts fed");
    assert_eq!(rx.progress(), 1.0, "reception must reach assembly");
    assert_eq!(
        rx.assemble(|s| Some(s.to_vec())).unwrap(),
        AssembleOutcome::Corrupt,
        "a false announcement must die on the bomb guard"
    );

    // Control arm: a compressed resource with an HONEST `d` is assembled.
    // Without it, "Corrupt" would be right at any ceiling. The size here is
    // deliberately different: an honest sender never produces 4 MiB in one
    // segment (`SenderError::NeedsSegmentation`), so the control arm must
    // stay under `MAX_EFFICIENT_SIZE`.
    let plain = vec![0u8; 512 * 1024];
    let (adv_ok, parts_ok) = make_compressed_with_declared_d(&plain, plain.len() as u64, sdu);
    let mut rx_ok = ResourceReceiver::accept(&adv_ok, sdu).unwrap();
    for p in &parts_ok {
        rx_ok.on_part(p);
    }
    match rx_ok.assemble(|s| Some(s.to_vec())).unwrap() {
        AssembleOutcome::Complete(a) => assert_eq!(a.data.len(), plain.len()),
        AssembleOutcome::Corrupt => panic!("an honest announcement must assemble"),
    }
}

#[test]
fn receiver_dedup_idempotent_parts() {
    let payload = b"dedupe".to_vec();
    let sdu = 4;
    let (adv, parts) = make_plain(&payload, sdu);
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    rx.take_request();
    // Send each part twice — received_count must not overflow.
    for p in &parts {
        rx.on_part(p);
        rx.on_part(p);
    }
    assert_eq!(rx.received_count, parts.len());
    match rx.assemble(|s| Some(s.to_vec())).unwrap() {
        AssembleOutcome::Complete(a) => assert_eq!(a.data, payload),
        AssembleOutcome::Corrupt => panic!(),
    }
}

/// `RES-EMPTY-HASHMAP-REQ-UNPARSEABLE`: a REQ that the paired decoder
/// does not parse has no right to go out on the wire.
///
/// An empty map (`m = b""`, `t > 0`) is reachable only from a hostile
/// peer, but the outcome was a silently broken wire: the EXHAUSTED flag obliges
/// `unpack_resource_req` to read `last_map_hash`, which is not in the packet,
/// and the parse slid by 4 bytes.
#[test]
fn an_empty_hashmap_never_emits_an_unparseable_request() {
    use min_packet::resource::unpack_resource_req;

    let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
    let sdu = 128;
    let (mut adv, _parts) = make_plain(&payload, sdu);
    adv.m.clear(); //         adv.m.clear(); // a hostile calling card: no map at all

    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    assert_eq!(rx.hashmap_height, 0, "scene: the map must be empty");
    let req = rx.take_request().expect("REQ must be formed");
    let decoded = unpack_resource_req(&req).expect("REQ must parse");
    assert!(
        !decoded.wants_more_hashmap,
        "without an anchor there is nothing to set the EXHAUSTED flag with"
    );
    assert_eq!(decoded.hash, adv.h, "hash must land in its place");
    assert!(decoded.requested_hashes.is_empty());

    // ── Control arm: with a NON-empty map the flag is still set
    // together with the anchor, so the HMU mechanism is not disabled too. ──
    let big: Vec<u8> = (0..12_000u32).map(|x| (x % 251) as u8).collect();
    let (mut adv2, parts2) = make_plain(&big, sdu);
    assert!(
        adv2.n as usize > HASHMAP_MAX_LEN,
        "scene: parts {} must exceed one map segment",
        adv2.n
    );
    adv2.m.truncate(HASHMAP_MAX_LEN * MAPHASH_LEN); // as `pack(0)`
    let mut rx2 = ResourceReceiver::accept(&adv2, sdu).unwrap();
    rx2.take_request();
    let mut fed = 0usize;
    let mut exhausted_req = None;
    for p in parts2.iter().take(HASHMAP_MAX_LEN) {
        fed += 1;
        if rx2.on_part(p) != PartOutcome::NeedRequest {
            continue;
        }
        let Some(bytes) = rx2.take_request() else {
            break;
        };
        let d = unpack_resource_req(&bytes).expect("REQ must parse");
        if d.wants_more_hashmap {
            exhausted_req = Some(d);
            break;
        }
    }
    assert!(fed > 0, "execution note: parts fed {fed}");
    let decoded2 = exhausted_req.expect("receiver must reach the edge of the map");
    assert!(
        decoded2.last_map_hash.is_some(),
        "EXHAUSTED flag must travel with the anchor"
    );
    assert_eq!(decoded2.hash, adv2.h, "hash must land in its place");
}

/// `RES-SEGMENT-OFFSET-UNCHECKED`: `segment` arrives from the wire as a `u64`
/// with no ceiling, and `i + segment * seg_len` panics in a debug build on
/// overflow — that is, ONE HMU packet brought down any debug build.
#[test]
fn one_hmu_packet_cannot_overflow_the_segment_offset() {
    let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
    let sdu = 128;
    let (adv, _parts) = make_plain(&payload, sdu);
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    let before = rx.hashmap_height;

    // Offsets at which `segment * HASHMAP_MAX_LEN` is unrepresentable.
    let mut applied = 0usize;
    for segment in [
        u64::MAX,
        u64::MAX / 2,
        (usize::MAX / HASHMAP_MAX_LEN) as u64 + 1,
    ] {
        rx.on_hashmap_update(segment, &[0xAA; MAPHASH_LEN]);
        applied += 1;
    }
    assert_eq!(applied, 3, "execution note: path traversed three times");
    assert_eq!(
        rx.hashmap_height, before,
        "a segment outside the map must not change it"
    );

    // Control arm: a legitimate segment 0 DOES change the map — otherwise the test
    // would also pass if `absorb_hashmap` never did anything.
    let mut rx2 = ResourceReceiver::accept(&adv, sdu).unwrap();
    rx2.hashmap[0] = None;
    rx2.hashmap_height = 0;
    rx2.on_hashmap_update(0, &[0xAA; MAPHASH_LEN]);
    assert_eq!(rx2.hashmap_height, 1, "segment 0 must be applied");
}

/// `RES-PART-FANOUT-ONE-PACKET-FILLS-WINDOW`: one packet lands in ONE
/// slot, even if the peer's map repeats the same `map_hash`.
///
/// Backlog measurement: 2533 slots on 634 packets = 4.0×; control (a map without
/// duplicates) — 1.00×. Here is the same pair, only at window scale.
#[test]
fn one_packet_fills_one_slot_not_the_whole_window() {
    let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
    let sdu = 128;
    let (mut adv, parts) = make_plain(&payload, sdu);

    // Hostile map: ALL slots carry the `map_hash` of the first part.
    let dup = map_hash(&parts[0], &adv.r);
    for slot in adv.m.chunks_exact_mut(MAPHASH_LEN) {
        slot.copy_from_slice(&dup);
    }

    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    rx.take_request();
    assert_eq!(rx.on_part(&parts[0]), PartOutcome::InFlight);
    let (filled, total) = rx.parts();
    assert_eq!(
        filled, 1,
        "one packet must occupy one slot of {total}, occupied {filled}"
    );

    // Scene discriminator: the window is LARGER than one slot, else "1" comes out
    // by itself and mean nothing.
    assert!(
        rx.window > 1,
        "the scene must have a window > 1, otherwise there is nowhere to observe the fan-out"
    );

    // Control arm: an honest map — the same packet is still accepted.
    let (adv_ok, parts_ok) = make_plain(&payload, sdu);
    let mut rx_ok = ResourceReceiver::accept(&adv_ok, sdu).unwrap();
    rx_ok.take_request();
    assert_eq!(rx_ok.on_part(&parts_ok[0]), PartOutcome::InFlight);
    assert_eq!(rx_ok.parts().0, 1, "honest reception was not harmed");
}

/// `RESOURCE-PART-RTX-TIMEOUT-UNBOUNDED-ABOVE`: the timeout comes FROM THE PEER
/// and used to be assigned bare, without an upper clamp — any arbitrarily
/// large value jammed the Resource transfer over this Link forever.
#[test]
fn a_peer_supplied_part_timeout_is_clamped_above() {
    use crate::consts::{
        clamp_part_rtx_timeout, part_rtx_timeout_for_rtt, LINK_STALE_HORIZON, MAX_EXTRA_WAIT,
        MAX_PART_RTX_TIMEOUT, MIN_PART_RTX_TIMEOUT, WATCHDOG_MAX_SLEEP,
    };

    // Arithmetic arms of the clamp.
    assert_eq!(clamp_part_rtx_timeout(f64::MAX), MAX_PART_RTX_TIMEOUT);
    assert_eq!(clamp_part_rtx_timeout(1e300), MAX_PART_RTX_TIMEOUT);
    assert_eq!(clamp_part_rtx_timeout(0.0), MIN_PART_RTX_TIMEOUT);
    assert_eq!(clamp_part_rtx_timeout(-1.0), MIN_PART_RTX_TIMEOUT);
    assert_eq!(clamp_part_rtx_timeout(f64::NAN), PART_RTX_TIMEOUT);
    assert_eq!(clamp_part_rtx_timeout(f64::INFINITY), PART_RTX_TIMEOUT);
    assert_eq!(part_rtx_timeout_for_rtt(Some(1e300)), MAX_PART_RTX_TIMEOUT);
    // Ceiling derivation: the `MAX_RETRIES` cycle fits within the Link's lifetime
    // TOGETHER WITH the back-off (`RES-RETRY-NO-BACKOFF`) — in RNS `max_extra_wait`
    // is also a term of `max_wait` (`Resource.py:631-632`), not a free
    // addition on top of the budget.
    assert!(
        (MAX_RETRIES as f64 + 1.0) * MAX_PART_RTX_TIMEOUT + MAX_EXTRA_WAIT <= LINK_STALE_HORIZON,
        "the ceiling must be derived from the Link horizon, accounting for rollback"
    );

    // Production path: a receiver to which the peer assigned "wait forever" must
    // REACH Failed. Without the clamp the deadline ran away to 1e308 s and `tick`
    // returned Idle until the end of time.
    let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
    let sdu = 128;
    let (adv, parts) = make_plain(&payload, sdu);
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    rx.set_part_rtx_timeout(f64::MAX);
    rx.take_request();
    rx.on_part(&parts[0]);

    // The clock is advanced by the REAL driver period (`Resource.py:137` = 1 s),
    // not "exactly one window": windows vary with the back-off, and a large step would
    // measure not the budget but its own coarseness (`PKT-F7`).
    let step = WATCHDOG_MAX_SLEEP;
    let mut now = 0.0f64;
    let mut ticks = 0usize;
    let mut failed_at = None;
    while now < LINK_STALE_HORIZON * 2.0 {
        if rx.tick(now) == RxTick::Failed {
            failed_at = Some(now);
            break;
        }
        ticks += 1;
        now += step;
    }
    let failed_at = failed_at.expect("a clamped timeout must lead to Failed");
    assert!(
        ticks >= MAX_RETRIES as usize,
        "execution note: ticks passed {ticks}"
    );
    // The upper bound = the budget itself plus the driver's rounding, one
    // period for each of the `MAX_RETRIES + 1` windows.
    let driver_rounding = (MAX_RETRIES as f64 + 1.0) * step;
    assert!(
        failed_at <= LINK_STALE_HORIZON + driver_rounding,
        "refusal must come within the Link's lifetime, not at {failed_at} s"
    );
    // And the lower one: the budget must be SPENT, otherwise the clamp would catch
    // "an arbitrarily large timeout" by turning it into an instant failure.
    assert!(
        failed_at >= LINK_STALE_HORIZON * 0.9,
        "a clamped cycle must choose almost the whole horizon, not {failed_at} s"
    );
}

/// TASK-796: two fast rounds in a row open the fast tier; RNS waits for
/// four. On the speed bench a 1 MiB file on a wire is ~9 % faster
/// (tcp_lan, tcp_wan; segments median over 5 seeds), nothing slower.
#[test]
fn two_fast_rounds_open_the_fast_tier() {
    use min_packet::resource::unpack_resource_req;
    const FAST_ROUNDS: usize = 2;
    /// One 128-byte part a millisecond: 128 kB/s, far past `RATE_FAST`.
    const GAP: f64 = 0.001;
    let payload: Vec<u8> = (0..3000u32).map(|x| (x % 251) as u8).collect();
    let sdu = 128;
    let (adv, parts) = make_plain(&payload, sdu);
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    let mut now = 0.0;
    let mut next = 0;
    for round in 0..FAST_ROUNDS {
        assert_eq!(
            rx.window().1,
            WINDOW_MAX_SLOW,
            "round {round}: still the slow tier"
        );
        let req = unpack_resource_req(&rx.take_request_at(now).unwrap()).unwrap();
        let asked = req.requested_hashes.len() / MAPHASH_LEN;
        for p in &parts[next..next + asked] {
            now += GAP;
            rx.on_part_at(p, now);
        }
        next += asked;
    }
    assert!(next < parts.len(), "scene: the file outlasts the rounds");
    assert_eq!(rx.rate_rounds(), (FAST_ROUNDS, 0));
    assert_eq!(rx.window().1, WINDOW_MAX_FAST, "the fast tier is open");
}

/// TASK-796: below the fast rate the slow tier's ceiling is 20, not RNS's
/// 10, so a clean round's doubling (TASK-793) goes past 10. On the speed
/// bench 1 MiB over a wire and the mixed path is ~8–11 % faster, nothing
/// slower.
#[test]
fn a_slow_link_doubles_the_window_past_ten() {
    use min_packet::resource::unpack_resource_req;
    /// One 128-byte part every 50 ms: 2560 B/s, between `RATE_VERY_SLOW`
    /// and `RATE_FAST`, so neither tier fires.
    const GAP: f64 = 0.05;
    let payload: Vec<u8> = (0..8000u32).map(|x| (x % 251) as u8).collect();
    let sdu = 128;
    let (adv, parts) = make_plain(&payload, sdu);
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    let mut now = 0.0;
    let mut next = 0;
    let mut rounds = Vec::new();
    for _ in 0..4 {
        let req = unpack_resource_req(&rx.take_request_at(now).unwrap()).unwrap();
        let asked = req.requested_hashes.len() / MAPHASH_LEN;
        rounds.push(asked);
        for p in &parts[next..next + asked] {
            now += GAP;
            rx.on_part_at(p, now);
        }
        next += asked;
    }
    assert!(next < parts.len(), "scene: the file outlasts the rounds");
    assert_eq!(rx.rate_rounds(), (0, 0), "scene: no tier fired");
    assert_eq!(rounds, [WINDOW, 2 * WINDOW, 4 * WINDOW, 20], "{rounds:?}");
}

/// RESOURCE-RETRY: a loss of a part leaves `outstanding>0` and
/// the normal path gets stuck; `tick` after a part timeout without
/// progress must re-request (RxTick::Request).
/// TASK-437: the round's last part arriving with a hole before it asks for
/// the hole at once; before, the round waited for the part timeout, which
/// kept a pull on a lossy BLE link idle most of its time.
#[test]
fn the_rounds_last_part_asks_again_for_the_hole_before_it() {
    use min_packet::resource::unpack_resource_req;
    let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
    let sdu = 128;
    let (adv, parts) = make_plain(&payload, sdu);
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    let first = unpack_resource_req(&rx.take_request().unwrap()).unwrap();
    let round = first.requested_hashes.len() / MAPHASH_LEN;
    assert_eq!(
        round, WINDOW,
        "scene: the first round asks for a cold window"
    );
    let (window_before, _) = rx.window();

    // Part 1 is lost; a part that is not the round's last waits.
    assert_eq!(rx.on_part(&parts[0]), PartOutcome::InFlight);
    assert_eq!(rx.on_part(&parts[2]), PartOutcome::InFlight);
    // The round's last part is in: the hole is lost, not late.
    assert_eq!(rx.on_part(&parts[round - 1]), PartOutcome::NeedRequest);
    assert_eq!(
        rx.window().0,
        window_before - 1,
        "the window pays for the loss as on the timeout path"
    );
    let again = unpack_resource_req(&rx.take_request().unwrap()).unwrap();
    assert_eq!(
        &again.requested_hashes[..MAPHASH_LEN],
        &adv.m[MAPHASH_LEN..2 * MAPHASH_LEN],
        "the hole comes first in the new round"
    );

    // Control arm: the window is a range from the first hole, so the new
    // round is the hole alone and closes the ordinary way; a second copy
    // of it is no part of anything.
    assert_eq!(rx.on_part(&parts[1]), PartOutcome::NeedRequest);
    assert_eq!(rx.window().0, window_before, "a clean round grows it back");
    assert_eq!(rx.on_part(&parts[1]), PartOutcome::NoMatch);
}

/// TASK-437, the other side: a short last part that overtakes the full ones
/// before it is not proof that they were lost (`first_message_once_sim`,
/// lossless, where the early re-request asked a whole round again).
#[test]
fn a_last_part_that_overtook_the_round_does_not_ask_again() {
    let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
    let sdu = 128;
    let (adv, parts) = make_plain(&payload, sdu);
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    rx.take_request().unwrap();
    let round = WINDOW;
    let (window_before, _) = rx.window();

    // The last part first, then one that passes only the hole before it:
    // neither leaves a hole passed by two parts.
    assert_eq!(rx.on_part(&parts[round - 1]), PartOutcome::InFlight);
    assert_eq!(rx.window().0, window_before, "no loss is paid for");
    // The overtaken parts come in and close the round the ordinary way.
    for p in &parts[..round - 2] {
        assert_eq!(rx.on_part(p), PartOutcome::InFlight);
    }
    assert_eq!(rx.on_part(&parts[round - 2]), PartOutcome::NeedRequest);
    // TASK-793: before the first loss a clean round doubles the window (it
    // added one).
    assert_eq!(rx.window().0, 2 * window_before, "a clean round grows it");
}

/// TASK-437 (a): with the driver's clock the part timeout runs from the
/// last activity — a part stored or a request taken (`Resource.py:604`,
/// `last_activity`) — not from the tick that saw progress. Before, the
/// deadline was re-set on the tick grid, so a hole after the last part was
/// asked again up to a whole timeout late.
#[test]
fn the_part_timeout_runs_from_the_last_part() {
    /// A clean driver step, finer than any window here.
    const STEP: f64 = 0.05;
    const RTX: f64 = 1.0;
    const PART_AT: f64 = 0.5;

    let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
    let sdu = 128;
    let (adv, parts) = make_plain(&payload, sdu);
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    rx.set_part_rtx_timeout(RTX);
    rx.take_request_at(0.0).unwrap();

    let mut at: Vec<f64> = Vec::new();
    let mut step = 0u32;
    while at.len() < 2 && step < 200 {
        let now = f64::from(step) * STEP;
        if (now - PART_AT).abs() < STEP / 2.0 {
            // One part comes; the rest of the round is lost.
            assert_eq!(rx.on_part_at(&parts[0], now), PartOutcome::InFlight);
        }
        if let RxTick::Request(_) = rx.tick(now) {
            at.push(now);
        }
        step += 1;
    }
    assert_eq!(at.len(), 2, "two re-requests expected, got {at:?}");
    assert!(
        (at[0] - (PART_AT + RTX)).abs() < STEP / 2.0,
        "the first re-request comes a timeout after the last part: {at:?}"
    );
    // The retry window is unchanged: a timeout plus the back-off, from the
    // re-request.
    let gap = at[1] - at[0];
    let expected = RTX + crate::consts::retry_extra_wait(1);
    assert!(
        (gap - expected).abs() < STEP / 2.0,
        "the retry window is {expected} s, got {gap}: {at:?}"
    );
}

/// TASK-440: once a round has been priced, the part deadline is the RNS one
/// (`Resource.py:599-604`): the time the outstanding parts take at the
/// measured rate, twice, plus `RETRY_GRACE_TIME`, from the last activity.
/// Losing the round's last part then costs a fraction of a second, not the
/// RTT-derived timeout with its 1 s floor. The counterfactual arm keeps the
/// old deadline on the same scene.
#[test]
fn the_part_deadline_follows_the_measured_rate() {
    use crate::consts::{PART_TIMEOUT_FACTOR_AFTER_RTT, RETRY_GRACE_TIME};
    const STEP: f64 = 0.001;
    const RTX: f64 = 1.0;
    /// Gap between two parts of a round.
    const GAP: f64 = 0.01;

    fn first_rerequest_after_the_lost_tail(from_eifr: bool) -> (f64, f64) {
        let payload: Vec<u8> = (0..3000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (adv, parts) = make_plain(&payload, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        rx.set_part_rtx_timeout(RTX);
        rx.set_part_deadline_from_eifr(from_eifr);
        let mut now = 0.0;
        rx.take_request_at(now).unwrap();
        // A clean first round prices the link.
        for (i, p) in parts[..WINDOW].iter().enumerate() {
            now += GAP;
            let expect = if i + 1 == WINDOW {
                PartOutcome::NeedRequest
            } else {
                PartOutcome::InFlight
            };
            assert_eq!(rx.on_part_at(p, now), expect);
        }
        rx.take_request_at(now).unwrap();
        // The second round loses only its last part. TASK-793: the clean
        // first round doubled the window (it was `WINDOW + 1`).
        let round = 2 * WINDOW;
        for p in &parts[WINDOW..WINDOW + round - 1] {
            now += GAP;
            assert_eq!(rx.on_part_at(p, now), PartOutcome::InFlight);
        }
        let last = now;
        loop {
            now += STEP;
            assert!(now < last + 10.0, "no re-request");
            if let RxTick::Request(_) = rx.tick(now) {
                return (last, now);
            }
        }
    }

    let (last, at) = first_rerequest_after_the_lost_tail(true);
    // First round: WINDOW parts of `sdu` bytes over WINDOW gaps.
    let eifr = (WINDOW * 128 * 8) as f64 / (WINDOW as f64 * GAP);
    let expected = PART_TIMEOUT_FACTOR_AFTER_RTT * (128 * 8) as f64 / eifr + RETRY_GRACE_TIME;
    assert!(
        (at - last - expected).abs() < 2.0 * STEP,
        "the re-request comes {expected} s after the last part, got {}",
        at - last
    );

    let (last, at) = first_rerequest_after_the_lost_tail(false);
    assert!(
        (at - last - RTX).abs() < 2.0 * STEP,
        "the counterfactual keeps the RTT-derived timeout, got {}",
        at - last
    );
}

/// TASK-792: a carried window above the bound starts at the bound, and the
/// ceiling it raises stays there too.
#[test]
fn a_carried_window_is_clamped_to_the_cap() {
    let payload: Vec<u8> = (0..3000u32).map(|x| (x % 251) as u8).collect();
    let sdu = 128;
    let (adv, _parts) = make_plain(&payload, sdu);
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    rx.set_window_cap(8);
    rx.set_start_window(30);
    assert_eq!(rx.window(), (8, 8), "window and ceiling at the cap");
}

/// TASK-794 AC#1: a round that lost its last part asks again a tenth of a
/// second past the time its outstanding part takes at the measured rate
/// (twice, as RNS prices it), not a quarter: the grace is the wait a lost
/// tail costs every time.
#[test]
fn a_lost_tail_is_asked_again_a_tenth_of_a_second_past_its_price() {
    use crate::consts::PART_TIMEOUT_FACTOR_AFTER_RTT;
    const STEP: f64 = 0.001;
    const GAP: f64 = 0.01;
    const GRACE: f64 = 0.1;
    let payload: Vec<u8> = (0..3000u32).map(|x| (x % 251) as u8).collect();
    let sdu = 128;
    let (adv, parts) = make_plain(&payload, sdu);
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    rx.set_part_rtx_timeout(1.0);
    let mut now = 0.0;
    rx.take_request_at(now).unwrap();
    for p in &parts[..WINDOW] {
        now += GAP;
        rx.on_part_at(p, now);
    }
    rx.take_request_at(now).unwrap();
    // The REQ asked for a whole window: the round is that long.
    let asked = rx.window().0;
    // The round loses only its last part.
    for p in &parts[WINDOW..WINDOW + asked - 1] {
        now += GAP;
        assert_eq!(rx.on_part_at(p, now), PartOutcome::InFlight);
    }
    let last = now;
    let at = loop {
        now += STEP;
        assert!(now < last + 10.0, "no re-request");
        if let RxTick::Request(_) = rx.tick(now) {
            break now;
        }
    };
    let eifr = (WINDOW * sdu * 8) as f64 / (WINDOW as f64 * GAP);
    let price = PART_TIMEOUT_FACTOR_AFTER_RTT * (sdu * 8) as f64 / eifr;
    assert!(
        (at - last - price - GRACE).abs() < 2.0 * STEP,
        "the lost tail is asked {} s past its price of {price} s, not {GRACE}",
        at - last - price
    );
}

/// TASK-440: a part asked again on the part timeout that then arrives twice
/// — the late original and the re-served copy — is a premature re-request,
/// counted on the second copy. A copy of a part that was asked only once
/// is not, whatever brought it.
#[test]
fn a_part_asked_again_on_timeout_and_arriving_twice_is_premature() {
    let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
    let sdu = 128;
    let (adv, parts) = make_plain(&payload, sdu);
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    rx.set_part_rtx_timeout(1.0);
    rx.take_request_at(0.0).unwrap();
    assert_eq!(rx.on_part_at(&parts[0], 0.1), PartOutcome::InFlight);

    // Control arm: a copy of a part asked once is no re-request at all.
    assert_eq!(rx.on_part_at(&parts[0], 0.2), PartOutcome::NoMatch);
    assert_eq!(rx.premature_rerequests(), (0, 0));

    // Parts 1.. are late, not lost: the timeout asks for them again.
    let mut now = 0.2;
    while !matches!(rx.tick(now), RxTick::Request(_)) {
        now += 0.05;
        assert!(now < 5.0, "no re-request on the part timeout");
    }
    assert_eq!(rx.on_part_at(&parts[1], now + 0.01), PartOutcome::InFlight);
    assert_eq!(rx.premature_rerequests(), (0, 0), "one copy so far");
    assert_eq!(rx.on_part_at(&parts[1], now + 0.02), PartOutcome::NoMatch);
    assert_eq!(
        rx.premature_rerequests(),
        (1, 0),
        "the second copy of a part asked again is the waste"
    );
    // Counted once per re-ask, not once per later copy.
    assert_eq!(rx.on_part_at(&parts[1], now + 0.03), PartOutcome::NoMatch);
    assert_eq!(rx.premature_rerequests(), (1, 0));
}

/// TASK-440 review: the re-ask record holds at most one mark per part, so a
/// peer that forces re-request after re-request (silence on a large
/// transfer) cannot grow it, and a failed transfer drops it.
#[test]
fn re_asks_of_the_same_parts_keep_one_mark_each() {
    let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
    let sdu = 128;
    let (adv, _parts) = make_plain(&payload, sdu);
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    rx.set_part_rtx_timeout(1.0);
    rx.take_request_at(0.0).unwrap();
    let mut now = 0.0;
    let mut re_asks = 0u32;
    while re_asks < 10 {
        now += 0.05;
        if let RxTick::Request(_) = rx.tick(now) {
            re_asks += 1;
        }
    }
    // Every re-ask asks a prefix of the cold window, which shrinks on each
    // loss before the REQ: the first already asks `WINDOW - 1` parts.
    assert_eq!(
        rx.reasked.len(),
        WINDOW - 1,
        "ten re-asks of the same parts, one mark per part"
    );
    while !matches!(rx.tick(now), RxTick::Failed) {
        now += 0.05;
        assert!(now < 1_000.0, "the receiver never gave up");
    }
    assert!(rx.reasked.is_empty(), "a failed transfer drops its marks");
}

/// TASK-440, the other cause: a hole asked again early by the round's last
/// part (TASK-437) that turns out to have been overtaken, not lost.
#[test]
fn a_hole_asked_again_early_and_arriving_twice_is_premature() {
    let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
    let sdu = 128;
    let (adv, parts) = make_plain(&payload, sdu);
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    rx.take_request().unwrap();
    assert_eq!(rx.on_part(&parts[0]), PartOutcome::InFlight);
    assert_eq!(rx.on_part(&parts[2]), PartOutcome::InFlight);
    assert_eq!(rx.on_part(&parts[WINDOW - 1]), PartOutcome::NeedRequest);
    rx.take_request().unwrap();
    assert_ne!(rx.on_part(&parts[1]), PartOutcome::NoMatch);
    assert_eq!(rx.on_part(&parts[1]), PartOutcome::NoMatch);
    assert_eq!(rx.premature_rerequests(), (0, 1));
}

#[test]
fn tick_rerequests_on_part_timeout() {
    let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
    let sdu = 128;
    let (adv, parts) = make_plain(&payload, sdu);
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    rx.take_request();
    // Deliver only the first part — the rest is "lost".
    assert_eq!(rx.on_part(&parts[0]), PartOutcome::InFlight);
    assert!(rx.progress() < 1.0);

    // First tick — sets the deadline (Idle).
    assert_eq!(rx.tick(0.0), RxTick::Idle);
    // Progress happened BEFORE the first tick (part[0]): the snapshot counted it,
    // so the next silence window ⇒ re-request.
    match rx.tick(crate::consts::PART_RTX_TIMEOUT + 0.5) {
        RxTick::Request(req) => assert!(!req.is_empty(), "re-request is non-empty"),
        other => panic!("expected Request, got {other:?}"),
    }
}

/// PKT-F7: the cost of a coarse driver.
///
/// Tests around it move the clock EXACTLY by the timeout and therefore see an ideal
/// watchdog. The real driver (`min_node::node_loop`) calls `tick` with a
/// fixed period, and a period LONGER than the timeout does not "lag slightly" —
/// it rounds the window UP to a multiple of itself. It is precisely on
/// this that the 5-second `Link.WATCHDOG_MAX_SLEEP` lived under the 6-second
/// [`PART_RTX_TIMEOUT`], although `Resource.py:137` requires 1 s.
#[test]
fn driver_period_coarser_than_timeout_inflates_the_retry_window() {
    /// `Link.py::WATCHDOG_MAX_SLEEP = 5` — the period at which the node loop
    /// ticked UNTIL PKT-F7. A literal: `min-resource` cannot depend on
    /// `min-node`, where the original constant lives.
    const LINK_WATCHDOG_MAX_SLEEP: f64 = 5.0;
    /// Sweep ceiling: the windows are certainly longer than both periods need.
    const MAX_DRIVER_STEPS: usize = 64;

    /// Second at which the receiver first re-requests a lost part,
    /// if the driver calls `tick` every `period` seconds.
    fn first_rerequest_at(period: f64) -> f64 {
        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (adv, parts) = make_plain(&payload, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).expect("accept");
        rx.take_request();
        // The first part arrived, the rest are "lost" — silence afterwards.
        assert_eq!(rx.on_part(&parts[0]), PartOutcome::InFlight);
        for step in 0..MAX_DRIVER_STEPS {
            let now = step as f64 * period;
            if let RxTick::Request(_) = rx.tick(now) {
                return now;
            }
        }
        panic!("re-request did not happen in {MAX_DRIVER_STEPS} ticks of {period} s");
    }

    // The tick from `Resource.py` resolves the window exactly: the cost is zero.
    assert_eq!(
        first_rerequest_at(crate::consts::WATCHDOG_MAX_SLEEP),
        PART_RTX_TIMEOUT,
        "tick 1 s must re-request exactly at PART_RTX_TIMEOUT"
    );
    // The tick from `Link.py` rounds the same window up to 10 s.
    let coarse = first_rerequest_at(LINK_WATCHDOG_MAX_SLEEP);
    assert!(
        coarse > PART_RTX_TIMEOUT,
        "a 5-second tick must inflate the 6-second window, got {coarse}"
    );
    assert_eq!(
        coarse,
        (PART_RTX_TIMEOUT / LINK_WATCHDOG_MAX_SLEEP).ceil() * LINK_WATCHDOG_MAX_SLEEP,
        "inflation = rounding up to a multiple of the driver period"
    );
}

/// `PKT-F17` G3: the measured RTT must also hold on the retry path.
///
/// The defect the test closes: extending the deadline AFTER silence took the
/// constant [`PART_RTX_TIMEOUT`] (6 s), whereas the initial setting and the
/// extension-by-progress took the adaptive `self.part_rtx_timeout`. So
/// RTT adaptation (`RNS-C2-S3b`) lived exactly one window and silently
/// evaporated where it was most needed — in ARQ on loss.
///
/// We measure the intervals between re-requests, not "a Request arrived": the presence
/// of a re-request does not distinguish the defect (it was there before the fix); only
/// its PERIOD distinguishes it.
#[test]
fn measured_rtt_survives_the_retry_path() {
    /// Certainly not equal to [`PART_RTX_TIMEOUT`] and divisible by the clock step.
    const FAST_RTX: f64 = 1.0;
    /// A small driver step, so that the deadline does not round up (`PKT-F7`).
    const STEP: f64 = 0.05;

    let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
    let sdu = 128;
    let (adv, parts) = make_plain(&payload, sdu);
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    rx.set_part_rtx_timeout(FAST_RTX);
    rx.take_request();
    // One part arrived, then silence — the hole is re-requested on timeout.
    assert_eq!(rx.on_part(&parts[0]), PartOutcome::InFlight);

    // Collecting the moments of the first three re-requests.
    let mut at: Vec<f64> = Vec::new();
    let mut now = 0.0f64;
    while at.len() < 3 && now < 100.0 {
        if let RxTick::Request(_) = rx.tick(now) {
            at.push(now);
        }
        now += STEP;
    }
    assert_eq!(at.len(), 3, "three re-requests were expected, got {at:?}");

    // The first — from the adaptive window (this half worked before the fix).
    assert!(
        (at[0] - FAST_RTX).abs() < STEP * 1.5,
        "the first re-request must come by the measured RTT, not by {PART_RTX_TIMEOUT}: {at:?}"
    );
    // The second and third — the very retry path. BEFORE the fix the interval here
    // jumped to the constant 6 s. The base is still measured, but to it
    // the `RES-RETRY-NO-BACKOFF` back-off is added: the window of the n-th unanswered
    // attempt = `FAST_RTX + n * PER_RETRY_DELAY`.
    for (n, w) in at.windows(2).enumerate() {
        let gap = w[1] - w[0];
        let expected = FAST_RTX + crate::consts::retry_extra_wait(n as u32 + 1);
        assert!(
            (gap - expected).abs() < STEP * 1.5,
            "retry interval {gap} must be {expected} (measured {FAST_RTX} + rollback), not the constant {PART_RTX_TIMEOUT}: {at:?}"
        );
    }
}

/// `RES-RETRY-NO-BACKOFF`: the window of each next unanswered attempt
/// is longer than the previous one by `PER_RETRY_DELAY` (`Resource.py:596-597`).
///
/// We measure NOT "the re-request arrived" — it did arrive before the fix — but the
/// intervals and the total silence budget until `Failed`. The control arm is computed
/// on the same scene from the constants: without back-off all `MAX_RETRIES + 1` windows
/// are equal, and the difference must be exactly [`MAX_EXTRA_WAIT`].
#[test]
fn retry_windows_grow_by_per_retry_delay() {
    use crate::consts::{MAX_EXTRA_WAIT, PER_RETRY_DELAY};
    /// Divides evenly both `PART_RTX_TIMEOUT` (6 s) and `PER_RETRY_DELAY`
    /// (0.5 s) — the firing moment lands exactly on the clock grid.
    const STEP: f64 = 0.25;
    /// Ceiling of the run: certainly more than the budget of both arms.
    const HORIZON: f64 = 600.0;

    let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
    let sdu = 128;
    let (adv, parts) = make_plain(&payload, sdu);
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    rx.take_request();
    // One part arrived, then the peer is silent forever.
    assert_eq!(rx.on_part(&parts[0]), PartOutcome::InFlight);

    let (mut at, mut ticks, mut failed_at) = (Vec::new(), 0usize, None);
    let mut now = 0.0f64;
    while now <= HORIZON {
        ticks += 1;
        match rx.tick(now) {
            RxTick::Request(_) => at.push(now),
            RxTick::Failed => {
                failed_at = Some(now);
                break;
            }
            RxTick::Idle => {}
        }
        now += STEP;
    }
    let failed_at = failed_at.expect("a silent peer must lead to Failed");
    // Production evidence: the path was traversed, not "did not crash."
    assert_eq!(
        at.len(),
        MAX_RETRIES as usize,
        "re-requests must be MAX_RETRIES, got {at:?}"
    );
    assert!(ticks > 600, "ticks driven: {ticks}");

    // Each window is longer than the previous one by exactly PER_RETRY_DELAY.
    for (k, w) in at.windows(2).enumerate() {
        let gap = w[1] - w[0];
        let expected = PART_RTX_TIMEOUT + (k as f64 + 1.0) * PER_RETRY_DELAY;
        assert!(
            (gap - expected).abs() < STEP,
            "window #{k} must be {expected} s, got {gap} s: {at:?}"
        );
    }

    // Against the control arm: how much silence was paid in total before the failure.
    let without_backoff = (MAX_RETRIES as f64 + 1.0) * PART_RTX_TIMEOUT;
    assert!(
        (without_backoff - 102.0).abs() < f64::EPSILON,
        "BEFORE: {without_backoff} s at an even pace"
    );
    assert!(
        (failed_at - 170.0).abs() < STEP,
        "AFTER: {failed_at} s with a growing window"
    );
    assert!(
        (failed_at - without_backoff - MAX_EXTRA_WAIT).abs() < STEP,
        "the difference must be exactly MAX_EXTRA_WAIT = {MAX_EXTRA_WAIT} s, got {}",
        failed_at - without_backoff
    );
}

/// RESOURCE-RETRY: under complete silence of the peer `tick` exhausts
/// `MAX_RETRIES` and marks the receive as failed (`RxTick::Failed`) —
/// the UI does not hang forever.
#[test]
fn tick_fails_after_max_retries() {
    let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
    let sdu = 128;
    let (adv, _parts) = make_plain(&payload, sdu);
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    rx.take_request();
    // Never deliver the parts; tick, advancing the clock. The step must
    // cover the LONGEST window: after `RES-RETRY-NO-BACKOFF` the windows
    // grow, and a step of one `PART_RTX_TIMEOUT` is no longer enough.
    let step = PART_RTX_TIMEOUT + crate::consts::retry_extra_wait(MAX_RETRIES) + 0.5;
    let mut now = 0.0;
    let mut failed = false;
    for _ in 0..(MAX_RETRIES as usize + 3) {
        if rx.tick(now) == RxTick::Failed {
            failed = true;
            break;
        }
        now += step;
    }
    assert!(failed, "receiver must fail after MAX_RETRIES");
}

/// `PKT-F1`: the TIME_WAIT trace answers a KNOCK and only it.
///
/// Three properties the mechanism rests on: (1) the knock — the last part —
/// is recognized; (2) any other part, including its own first one, is NOT
/// counted as a knock (otherwise every late duplicate would be paid with an extra
/// `RESOURCE_PRF`); (3) the trace is time-bounded, i.e. node memory does not
/// grow with the number of received Resources.
#[test]
fn proof_echo_answers_only_the_knock_and_expires() {
    let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
    let sdu = 128;
    let (adv, parts) = make_plain(&payload, sdu);
    assert!(parts.len() > 1, "a multi-part resource is needed");
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    for p in &parts {
        rx.on_part(p);
    }
    let AssembleOutcome::Complete(a) = rx.assemble(|s| Some(s.to_vec())).unwrap() else {
        panic!("resource must assemble");
    };

    let mut echo = rx.into_proof_echo(a.proof_payload.clone()).expect("trace");
    assert_eq!(echo.proof_payload(), a.proof_payload.as_slice());
    assert!(
        echo.matches(parts.last().expect("last")),
        "a knock with the last part must be recognized"
    );
    assert!(
        !echo.matches(&parts[0]),
        "a non-last part does not count as a knock"
    );
    assert!(!echo.matches(b"chunk from another resource entirely"));

    // TIME_WAIT: the first tick sets the reference point (as for the receiver).
    assert!(!echo.tick(100.0), "the first tick only sets the deadline");
    assert!(
        !echo.tick(100.0 + PROOF_ECHO_TIME_WAIT - 0.1),
        "still alive"
    );
    assert!(
        echo.tick(100.0 + PROOF_ECHO_TIME_WAIT),
        "the trace must expire"
    );
}

/// `PKT-F1b` MEASUREMENT: how many echoes one assembled resource costs.
///
/// The backlog premise ("the echo answers ANY matching part") was WRONG —
/// the check always went only against the last part. Also wrong was the
/// proposed recipe "tell a knock from a regular retransmission by the fact that"
/// the knock is the last part of an assembled resource": exactly this was
/// implemented. The real defect: the check was CLEAN, i.e.
/// unbounded in the number of firings: a regular retransmission of the last
/// part is indistinguishable from a knock BY CONTENT, and every arrival of it in the
/// 30 s TIME_WAIT was paid with an extra proof.
///
/// Measured on one scene: 20 arrivals of the last part.
#[test]
fn echo_budget_bounds_the_answers_to_the_knock_schedule() {
    /// Arrivals of the last part in the scene (of which at most
    /// [`MAX_PROOF_KNOCKS`](crate::consts::MAX_PROOF_KNOCKS) are knocks; the rest —
    /// regular retransmissions and mesh duplicates).
    const ARRIVALS: usize = 20;

    let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
    let sdu = 128;
    let (adv, parts) = make_plain(&payload, sdu);
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    for p in &parts {
        rx.on_part(p);
    }
    let AssembleOutcome::Complete(a) = rx.assemble(|s| Some(s.to_vec())).unwrap() else {
        panic!("resource must assemble");
    };
    let echo = rx.into_proof_echo(a.proof_payload).expect("trace");

    let last = parts.last().expect("last");
    let echoes = (0..ARRIVALS).filter(|_| echo.matches(last)).count();

    assert_eq!(
        echoes,
        crate::consts::MAX_PROOF_KNOCKS as usize,
        "the echo must be bounded by the knock budget, not by the number of arrivals"
    );
    // Control "before": the check was clean ⇒ it would answer all 20.
    assert!(
        echoes < ARRIVALS,
        "before the fix there were exactly as many echoes as arrivals ({ARRIVALS})"
    );
    assert_eq!(echo.answers_left(), 0, "budget spent");
}

/// `PKT-F1b`: an exhausted trace must expire immediately — otherwise it
/// would survive to the end of TIME_WAIT, paying memory and a hash check on every
/// incoming part, while answering no one by construction.
#[test]
fn a_spent_echo_expires_without_waiting_out_time_wait() {
    let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
    let sdu = 128;
    let (adv, parts) = make_plain(&payload, sdu);
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
    for p in &parts {
        rx.on_part(p);
    }
    let AssembleOutcome::Complete(a) = rx.assemble(|s| Some(s.to_vec())).unwrap() else {
        panic!("resource must assemble");
    };
    let mut echo = rx.into_proof_echo(a.proof_payload).expect("trace");

    assert!(!echo.tick(0.0), "a fresh trace lives");
    let last = parts.last().expect("last");
    for _ in 0..crate::consts::MAX_PROOF_KNOCKS {
        assert!(echo.matches(last));
    }
    assert!(
        echo.tick(0.0),
        "having spent the budget, the trace must expire at once, not after TIME_WAIT"
    );
}

/// `PKT-F1`: TIME_WAIT must overlap the knock schedule — otherwise the
/// receiver dies before the last knock, and the mechanism fixes only the
/// first losses. Derivation in `consts.rs`; a test holds it against drift.
#[test]
fn time_wait_outlives_the_knock_schedule() {
    let last_knock_at = crate::consts::MAX_PROOF_KNOCKS as f64 * crate::consts::PART_RTX_TIMEOUT;
    assert!(
        PROOF_ECHO_TIME_WAIT > last_knock_at,
        "TIME_WAIT {PROOF_ECHO_TIME_WAIT} does not cover the last knock at {last_knock_at}"
    );
}

/// C6: the demultiplexer (min-node) tries each incoming part on
/// all receivers of the Link. A foreign part must NOT inflate the flow control
/// of a non-owner receiver. Regression: with `outstanding_parts==0` the tail of
/// `on_part` incremented `window`/`window_min` on a non-matching part.
#[test]
fn on_part_no_match_at_zero_outstanding_is_pure_noop() {
    let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
    let sdu = 128;
    let (adv, _parts) = make_plain(&payload, sdu);
    let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();

    // Fresh receiver: outstanding_parts==0, no progress.
    assert_eq!(rx.outstanding_parts, 0);
    let window_before = rx.window;
    let window_min_before = rx.window_min;
    let progress_before = rx.progress_marker;

    // A foreign part (not from this resource) — no matches in the hashmap ⇒
    // an explicit NoMatch (the demux uses it as "not mine").
    let foreign = b"this chunk belongs to another resource entirely";
    assert_eq!(rx.on_part(foreign), PartOutcome::NoMatch);

    // A genuine no-op: the window and progress did not move.
    assert_eq!(
        rx.window, window_before,
        "a foreign part must not grow the window"
    );
    assert_eq!(
        rx.window_min, window_min_before,
        "a foreign part must not grow window_min"
    );
    assert_eq!(rx.progress_marker, progress_before);
    assert_eq!(rx.received_count, 0);
}

// ─────────────── RES-INCOMING-UNCAPPED: ceiling on adv.t ───────────────

/// A sender exactly at the segmentation boundary. Returns its
/// advertisement — the very one that reception must accept.
///
/// Built with the real `min_crypto::xor_resource_stream`, not a stub: the
/// boundary is about how much the stream adds on top of the payload, and
/// a stub would answer that for the cipher. The cipher also whitens the
/// repeated `0xA5` chunks, which would otherwise collide on `map_hash`.
fn advertisement_at_the_segmentation_boundary() -> ResourceAdvertisement {
    let payload = vec![0xA5u8; crate::consts::MAX_EFFICIENT_SIZE];
    let stream_nonce = crate::hash::resource_hash(&payload, &[5, 6, 7, 8]);
    let (_tx, adv) = crate::sender::ResourceSender::new(
        &payload,
        &payload,
        false,
        &[1, 2, 3, 4],
        &[5, 6, 7, 8],
        crate::consts::SDU,
        None,
        |p| {
            let mut stream = p.to_vec();
            min_crypto::xor_resource_stream(&[0x11u8; 64], &stream_nonce, &mut stream);
            stream
        },
    )
    .expect("at the very boundary the sender must assemble");
    adv
}

/// A ceiling guard, and it guards a PAIR of quantities, not one.
///
/// The naive `adv.t <= MAX_EFFICIENT_SIZE` looks obviously correct and
/// rejects our own honest maximum: segmentation looks at
/// `original.len()`, while the advertisement carries `t = stream.len()`, the
/// already-encrypted stream. If they diverged silently, the symptom would be
/// "large attachments do not arrive" and one would search for it in encryption.
///
/// Therefore two assertions at once: that the boundary PASSES and that it
/// passes NOT with a margin (`t` is indeed larger than `MAX_EFFICIENT_SIZE`).
/// The second is required: without it the unit would stay green even in the case
/// where the stream expansion once became zero — that is, it would stop
/// guarding exactly what it was created for.
#[test]
fn the_largest_honest_transfer_is_still_accepted() {
    let adv = advertisement_at_the_segmentation_boundary();
    let t = adv.t as usize;
    assert!(
        t > crate::consts::MAX_EFFICIENT_SIZE,
        "the stream gained nothing above the load ({t} <= {}) — so this arm no longer guards the discrepancy between two quantities it was written for",
        crate::consts::MAX_EFFICIENT_SIZE
    );
    assert!(
        t <= crate::consts::MAX_TRANSFER_SIZE,
        "honest maximum {t} outgrew its own ceiling {} — the stream grew, STREAM_OVERHEAD_MAX is out of date",
        crate::consts::MAX_TRANSFER_SIZE
    );
    ResourceReceiver::accept(&adv, crate::consts::SDU).expect("honest maximum must be accepted");
}

/// One byte over the ceiling — a refusal. A pair to the arm above: it holds the lower
/// bound of the admission window, this one the upper; neither alone would
/// distinguish "the ceiling in place" from "no ceiling at all".
#[test]
fn a_transfer_one_byte_over_the_cap_is_refused() {
    let mut adv = advertisement_at_the_segmentation_boundary();
    adv.t = (crate::consts::MAX_TRANSFER_SIZE + 1) as u64;
    let err = ResourceReceiver::accept(&adv, crate::consts::SDU)
        .expect_err("a size above the ceiling must be rejected");
    assert!(
        matches!(err, ReceiverError::InvalidAdvertisement(w) if w.contains("transfer size")),
        "refusal must name the REASON: {err}"
    );
}

/// The cost of one accepted receiver BEFORE the first byte, as a number, not in
/// words.
///
/// Computed from type sizes, not by an RSS measurement: the allocator rounds, and
/// a measurement would answer for it. The point of the arm: to fix that the ceiling on
/// `t` really LOWERS the cost, and to name by how much: until this
/// number is named, "the cap is overstated sixfold" remains an opinion.
#[test]
fn the_cap_names_the_price_of_one_receiver_before_the_first_byte() {
    let per_part = std::mem::size_of::<Option<Vec<u8>>>() + std::mem::size_of::<Option<[u8; 4]>>();

    let honest_parts = crate::consts::MAX_TRANSFER_SIZE.div_ceil(crate::consts::SDU);
    let honest = honest_parts * per_part;
    let widest = crate::consts::MAX_PARTS * per_part;

    // (1 MiB − 1 + 4) / 438, rounded up (TASK-636; it was 2533 at SDU = 414).
    assert_eq!(honest_parts, 2395, "honest maximum of parts at SDU = 438");
    assert!(
        widest / honest >= 6,
        "the secondary ceiling is no longer wider than the primary ({widest} vs {honest}) — so the guard roles got mixed"
    );
    assert!(
        honest < 128 * 1024,
        "the receiver holds {honest} B before the first byte — the ceiling on `t` no longer holds the price"
    );
}

/// TASK-325 F2: a 10-byte frame whose header asks for a 2^27 window made the
/// decoder reserve 128 MiB before producing a byte. Anything above
/// [`crate::consts::RESOURCE_WINDOW_LOG_MAX`] is refused as invalid.
#[test]
fn a_frame_asking_for_a_window_above_the_cap_is_refused() {
    use std::io::Write;
    let log = crate::consts::RESOURCE_WINDOW_LOG_MAX + 1;
    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
    enc.window_log(log).unwrap();
    enc.write_all(&[0x42u8; 1000]).unwrap();
    let frame = enc.finish().unwrap();
    assert!(
        matches!(
            decompress_bombguarded(&frame, decompress_ceiling(MAX_EFFICIENT_SIZE)),
            Err(ReceiverError::Decompress(_))
        ),
        "a 2^{log} window was accepted"
    );
}

/// The window cap must admit every honest frame: the largest segment the
/// receiver accepts, compressed by the real sender, decodes under it.
#[test]
fn the_largest_honest_segment_decodes_under_the_window_cap() {
    let largest = MAX_EFFICIENT_SIZE + crate::consts::DECOMPRESS_CEILING_SLACK;
    let payload: Vec<u8> = (0..largest as u32).map(|x| (x % 251) as u8).collect();
    let (stream, compressed) = crate::compress::auto_compress(&payload);
    assert!(compressed, "a periodic payload compresses");
    let restored = decompress_bombguarded(&stream, decompress_ceiling(MAX_EFFICIENT_SIZE));
    assert!(
        restored.as_deref() == Ok(&payload[..]),
        "honest frame refused: {:?}",
        restored.err()
    );
}

/// TASK-324/325 F1: a legacy (v0.7) frame of 32 bytes made the legacy decoder
/// allocate 92 MB past any window cap. zstd builds without `legacy`, so the
/// magic is unknown.
#[test]
fn a_legacy_format_frame_is_refused_before_any_allocation() {
    const LEGACY_V07: [u8; 32] = [
        0x27, 0xb5, 0x2f, 0xfd, 0x00, 0x83, 0x4f, 0x00, 0x99, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x27,
        0xd8, 0x51,
    ];
    match decompress_bombguarded(&LEGACY_V07, decompress_ceiling(MAX_EFFICIENT_SIZE)) {
        Err(ReceiverError::Decompress(reason)) => {
            assert!(
                reason.contains("Unknown frame descriptor"),
                "legacy decoder ran: {reason}"
            )
        }
        other => panic!("legacy frame accepted: {other:?}"),
    }
}
