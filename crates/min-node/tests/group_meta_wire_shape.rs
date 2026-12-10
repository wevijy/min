// SPDX-License-Identifier: Apache-2.0
//! `GROUP-META-CLEAR-LXMF`: **what a relay learns about a group without holding a single
//! key.**
//!
//! The backlog record claimed that group meta travels as "signed clear LXMF", and
//! therefore "the group's membership and the fact of an invitation are visible to every relay
//! on the path". No instrument showed this — and without one a zero in the report
//! reads as "not visible", although it means "did not look".
//!
//! The relay is modelled literally here: it is given exactly the bytes that go into
//! `transport.broadcast`, and NOT A SINGLE key. Four different questions that the
//! record mixed into one:
//!
//! | question | what we measure with | what came out |
//! |---|---|---|
//! | CONTENT visible? (who invites whom) | search for known bytes on wire | **no**, AEAD-sealed |
//! | not correspondence visible? | `destination_type` in byte `[0]` | **yes**: SINGLE vs LINK |
//! | group meta among opportunistic meta? | length vs SINGLE band | **yes**: 2379 B vs 227..=475 |
//! | addressee's group role visible? | length and packet count per addressee | **no** (see 3-4) |
//!
//! So the record's conclusion holds, but the cause it named does not — and twice over.
//! The matter is not the plaintext (there is none), nor only the length: a 1-1 body today does not
//! travel as a SINGLE packet at all, so the first sign is the CLASS of the frame, and the
//! length is the second. Encryption cures neither: XChaCha20 is a stream cipher
//! (`ciphertext.len() == plaintext.len()`), there is no padding in the envelope, and byte
//! `[0]` is not encrypted at all.
//!
//! Control arms are mandatory in every measurement: in the first, the same search over the
//! UNencrypted LXMF (otherwise "not found" is indistinguishable from "looked for the wrong thing");
//! in the second, `kp_req`, which does fall into the band (otherwise the band could be
//! invented as narrow); in the third, a "before" counterfactual on the same scene; in the
//! fifth, two 1-1 messages of different lengths (otherwise "class" would just be another
//! name for size).
//!
//! Honest boundary: the wire is measured, not the air. Timings, the send order and the
//! radio fingerprint of the interface are outside this instrument.

// Printing to stdout/stderr here is the PURPOSE of the file (binary/example/test), not a
// debug trace. The "logging only via tracing" rule (workspace lint
// print_stdout) does not apply to it, so it is lifted targetedly, not globally.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::group::session::GroupRegistry;
use min_packet::{DataPacket, CONTEXT_NONE};
use std::collections::{BTreeMap, BTreeSet};

/// Exactly what `send_opportunistic` does after the `is_pq_bound` check:
/// the envelope under the pair with the recipient (`pair::send::seal_for_peer`, TASK-170 §8)
/// + `DataPacket` + the bytes onto the air.
fn on_the_wire(
    recipient: &min_identity::PublicIdentity,
    dest_hash: [u8; ADDRESS_LEN],
    signed_lxmf: &[u8],
) -> Vec<u8> {
    // TASK-348: without the destination the packet header names.
    let envelope = min_crypto::pair_envelope::seal(
        recipient,
        &PAIR_SEED,
        min_lxmf::opportunistic_body(signed_lxmf),
    );
    DataPacket::new(dest_hash, envelope, CONTEXT_NONE).to_bytes()
}

/// The pair a scene's sender holds with each recipient.
const PAIR_SEED: [u8; min_crypto::pair_envelope::PAIR_SEED_LEN] =
    [0x5E; min_crypto::pair_envelope::PAIR_SEED_LEN];

fn lxmf_dest(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&id.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

/// Real MLS artifacts: Alice creates a group with Bob, then adds
/// Carol. The add BURST for Carol is measured — the Welcome for her, the Commit and
/// the welcome_relay for Bob.
struct Invite {
    alice: PrivateIdentity,
    bob: PrivateIdentity,
    carol_dest: [u8; ADDRESS_LEN],
    bob_kp: Vec<u8>,
    welcome: Vec<u8>,
    commit: Vec<u8>,
    group_id: Vec<u8>,
}

fn real_invite() -> Invite {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let bob_id: [u8; ADDRESS_LEN] = bob.public().hash();
    let carol_id: [u8; ADDRESS_LEN] = carol.public().hash();

    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[bob_id], &mut alice_store, 1_000)
        .unwrap();

    let mut bob_reg = GroupRegistry::new();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    alice_reg
        .handle_kp_response(bob_id, &bob_kp, &mut alice_store)
        .unwrap()
        .unwrap();

    // The Commit appears only from the second member: without Carol Bob would not have
    // a real Commit, and the burst would be measured on a stub.
    let mut carol_reg = GroupRegistry::new();
    alice_reg
        .register_pending_invite(&alice, &gid, carol_id, 2_000)
        .unwrap();
    let carol_kp = carol_reg
        .handle_kp_request(&carol, alice.public().hash(), 1_000)
        .unwrap();
    let out = alice_reg
        .handle_kp_response(carol_id, &carol_kp, &mut alice_store)
        .unwrap()
        .unwrap();

    Invite {
        alice,
        bob,
        carol_dest: Destination::single_input(&carol.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash,
        bob_kp,
        welcome: out.welcome_bytes,
        commit: out.commit_bytes,
        group_id: gid,
    }
}

/// The packets of the add-member BURST — with the same builder as the `kp_resp` arm, in
/// `node_loop`. Since `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` the burst carries
/// no owner anchor: the owner binding rides inside the Welcome bytes.
///
/// `GROUP-BURST-SORTS-RECIPIENTS`: the payload is ONE for all recipients, including the
/// newcomer — Welcome, Commit and relay-target in one triple field. The length
/// does not depend on the recipient's key (XChaCha20 is a stream cipher), so all three are
/// sealed to the same public key: the length is measured, not the addressing.
///
/// Returns `(class, addressee, wire)`: the addressee is needed by the third measurement:
/// there the question is not "what length is the packet" but "does the wire DIVIDE the RECIPIENTS".
fn burst_wires(inv: &Invite) -> Vec<(&'static str, [u8; ADDRESS_LEN], Vec<u8>)> {
    let bob_dest = lxmf_dest(&inv.bob);
    let bob_pub = inv.bob.public();

    [("burst→newcomer", inv.carol_dest), ("burst→old", bob_dest)]
        .into_iter()
        .map(|(class, dest)| {
            let wire = on_the_wire(
                &bob_pub,
                dest,
                &min_lxmf::build_mls_add_burst(
                    &inv.alice,
                    dest,
                    1.0,
                    &inv.carol_dest,
                    &inv.welcome,
                    &inv.group_id,
                    &inv.commit,
                    &[dest; min_lxmf::WELCOME_FORWARDERS],
                )
                .expect("fits the cap"),
            );
            (class, dest, wire)
        })
        .collect()
}

/// **The "before" counterfactual** on the same scene: the former burst layout — the Welcome
/// to the newcomer, the Commit and a separate `welcome_relay` to each old member.
///
/// The builders are alive (they also serve the retry tick and the relayer's forward), so
/// "before" is measured in the same run, not stored as a number in the report: the removal
/// of the defect is seen as the DIFFERENCE of two arms, not as an assertion about the past.
fn legacy_burst_wires(inv: &Invite) -> Vec<(&'static str, [u8; ADDRESS_LEN], Vec<u8>)> {
    let bob_dest = lxmf_dest(&inv.bob);
    let bob_pub = inv.bob.public();

    vec![
        (
            "welcome→newcomer",
            inv.carol_dest,
            on_the_wire(
                &bob_pub,
                inv.carol_dest,
                &min_lxmf::build_mls_welcome(&inv.alice, inv.carol_dest, 1.0, &inv.welcome)
                    .expect("fits the cap"),
            ),
        ),
        (
            "commit→old",
            bob_dest,
            on_the_wire(
                &bob_pub,
                bob_dest,
                &min_lxmf::build_mls_commit(&inv.alice, bob_dest, 1.0, &inv.commit)
                    .expect("fits the cap"),
            ),
        ),
        (
            "relay→old",
            bob_dest,
            on_the_wire(
                &bob_pub,
                bob_dest,
                &min_lxmf::build_mls_welcome_relay(
                    &inv.alice,
                    bob_dest,
                    1.0,
                    &inv.carol_dest,
                    &inv.welcome,
                    &inv.group_id,
                    &[bob_dest; min_lxmf::WELCOME_FORWARDERS],
                )
                .expect("fits the cap"),
            ),
        ),
    ]
}

/// Meta packets OUTSIDE the burst: the invitation handshake.
fn handshake_wires(inv: &Invite) -> Vec<(&'static str, Vec<u8>)> {
    let bob_dest = lxmf_dest(&inv.bob);
    let alice_dest = lxmf_dest(&inv.alice);
    vec![
        (
            "kp_req",
            on_the_wire(
                &inv.bob.public(),
                bob_dest,
                &min_lxmf::build_kp_request(&inv.alice, bob_dest, 1.0),
            ),
        ),
        (
            "kp_resp",
            on_the_wire(
                &inv.alice.public(),
                alice_dest,
                &min_lxmf::build_kp_response(&inv.bob, alice_dest, 1.0, &inv.bob_kp),
            ),
        ),
    ]
}

/// The reference arm: an opportunistic SINGLE packet from the same sender to the same
/// recipient. The wire length for a text of `n` bytes.
///
/// **This is NOT the path of ordinary correspondence**: the 1-1 body once travelled this way, today
/// it is intercepted in `node_loop` and goes out as a Link packet (measurement 5). Through
/// this builder go channel posts, receipts and other opportunistic meta, and the band
/// below describes exactly their class.
fn opportunistic_wire_len(alice: &PrivateIdentity, bob: &PrivateIdentity, n: usize) -> usize {
    let lxmf = min_lxmf::build_with_fields(alice, lxmf_dest(bob), 1.0, &vec![b'a'; n], None, None);
    let wire = on_the_wire(&bob.public(), lxmf_dest(bob), &lxmf);
    wire.len()
}

/// The band of lengths reachable by an opportunistic message in ONE packet.
fn opportunistic_single_packet_band(inv: &Invite) -> BTreeSet<usize> {
    let ceiling = min_packet::mtu::ORIGINATOR_WIRE_MAX;
    let mut band = BTreeSet::new();
    let mut n = 0usize;
    loop {
        let len = opportunistic_wire_len(&inv.alice, &inv.bob, n);
        if len > ceiling {
            break;
        }
        band.insert(len);
        n += 1;
    }
    band
}

/// **Measurement 1: the content is not visible.** This is the refutation of the record: "clear
/// LXMF" is the name of the send path (bypassing the PQXDH session), not a property of the wire.
/// `send_opportunistic` seals the envelope under the pair, and the relay cannot extract
/// from the packet either the group_id, the Welcome, or the address of the second member.
#[test]
fn a_relay_without_keys_finds_nothing_of_the_group_in_the_wire() {
    let inv = real_invite();
    let bob_dest = lxmf_dest(&inv.bob);
    let alice_dest = lxmf_dest(&inv.alice);

    // The packet's RECIPIENT address is excluded from the search deliberately: on the wire it
    // must be present, otherwise the packet has no one to hand it to, and any
    // 1-1 message looks the same. Everything else on the list is already about the group.
    let hunt = |wire: &[u8], addressee: [u8; ADDRESS_LEN]| -> Vec<&'static str> {
        let needles: Vec<(&'static str, Vec<u8>)> = vec![
            ("newcomer address", inv.carol_dest.to_vec()),
            ("old member address", bob_dest.to_vec()),
            ("owner address", alice_dest.to_vec()),
            ("group_id", inv.group_id.clone()),
            ("welcome_bytes[..32]", inv.welcome[..32].to_vec()),
            ("commit_bytes[..32]", inv.commit[..32].to_vec()),
            ("keypackage[..32]", inv.bob_kp[..32].to_vec()),
        ];
        needles
            .into_iter()
            .filter(|(_, n)| n.as_slice() != addressee.as_slice())
            .filter(|(_, n)| wire.windows(n.len()).any(|w| w == n.as_slice()))
            .map(|(what, _)| what)
            .collect()
    };

    for (class, addressee, wire) in burst_wires(&inv) {
        let seen = hunt(&wire, addressee);
        assert!(
            seen.is_empty(),
            "burst, class {class}: the keyless relay read {seen:?} off the wire"
        );
    }
    for (class, wire) in handshake_wires(&inv) {
        let addressee = if class == "kp_req" {
            bob_dest
        } else {
            alice_dest
        };
        let seen = hunt(&wire, addressee);
        assert!(
            seen.is_empty(),
            "handshake, class {class}: the keyless relay read {seen:?} off the wire"
        );
    }

    // Control of the discriminator: we can search. The same search over the UNENCRYPTED
    // LXMF finds everything — so the empty lists above mean "sealed", and not
    // "searched with the wrong search".
    let plain = min_lxmf::build_mls_welcome_relay(
        &inv.alice,
        bob_dest,
        1.0,
        &inv.carol_dest,
        &inv.welcome,
        &inv.group_id,
        &[bob_dest; min_lxmf::WELCOME_FORWARDERS],
    )
    .expect("fits the cap");
    for (what, needle) in [
        ("group_id", inv.group_id.clone()),
        ("welcome_bytes[..32]", inv.welcome[..32].to_vec()),
        ("newcomer address", inv.carol_dest.to_vec()),
    ] {
        assert!(
            plain.windows(needle.len()).any(|w| w == needle.as_slice()),
            "search control failed: «{what}» not found even in the open \
             LXMF — so the empty lists above prove nothing"
        );
    }
}

/// **Measurement 2: within the opportunistic class, meta is visible by size.** This is half of
/// the pin of the open line `GROUP-META-SIZE-CLASS-VISIBLE`; the other half is
/// measurement 5, and that one is stronger.
///
/// An opportunistic message in one packet lives in a narrow band (the ceiling is
/// `ORIGINATOR_WIRE_MAX`), while group meta is nine times longer and physically does not
/// fit into it. So among the packets of ONE class (SINGLE,
/// `CONTEXT_NONE`) the relay distinguishes group meta by size alone.
///
/// What the measurement does NOT say (the record asserted it): that meta is told apart this way
/// from "ordinary correspondence". The 1-1 body does not go through this builder (measurement 5) —
/// the band below belongs to channel posts and receipts.
///
/// The test **pins the defect**, not its absence: a "fits" that turned green
/// here would mean that the meta had been moved to Resource-over-Link and the line should
/// be closed.
#[test]
fn group_meta_is_a_different_size_class_than_opportunistic_traffic() {
    let inv = real_invite();
    let band = opportunistic_single_packet_band(&inv);
    let lo = *band.iter().next().unwrap();
    let hi = *band.iter().next_back().unwrap();
    println!("opportunistic-traffic band in one packet: {lo}..={hi} bytes");

    for (class, _, wire) in burst_wires(&inv) {
        println!("{class:>16}: {:>5} bytes", wire.len());
        assert!(
            !band.contains(&wire.len()),
            "{class} ({} B) suddenly landed in the opportunistic lane — if true, \
             GROUP-META-SIZE-CLASS-VISIBLE should be closed",
            wire.len()
        );
    }

    let hs = handshake_wires(&inv);
    let len_of = |name: &str| {
        hs.iter()
            .find(|(c, _)| *c == name)
            .map(|(_, w)| w.len())
            .expect("class built")
    };
    let (kp_req_len, kp_resp_len) = (len_of("kp_req"), len_of("kp_resp"));
    println!("{:>16}: {kp_resp_len:>5} bytes", "kp_resp");
    assert!(
        !band.contains(&kp_resp_len),
        "kp_resp ({kp_resp_len} B) is inside the opportunistic lane — the measurement is stale"
    );

    // The control arm of the band: `kp_req` DOES fall into it. Without this, "everything outside
    // the band" could simply mean an invented, too-narrow band.
    println!(
        "{:>16}: {kp_req_len:>5} bytes (control — inside the band)",
        "kp_req"
    );
    assert!(
        band.contains(&kp_req_len),
        "lane control failed: even kp_req ({kp_req_len} B) is outside \
         {lo}..={hi} — the lane was measured incorrectly"
    );
}

/// **Measurement 3: the burst no longer sorts its recipients — neither by length nor by the
/// NUMBER of packets.** The pin of the line `GROUP-BURST-SORTS-RECIPIENTS`.
///
/// Nobody sees the whole burst in the mesh, but each node on the path sees its own piece; before,
/// the piece itself named the recipient: the newcomer was sent ONE packet of one
/// length, the old member TWO packets of two other lengths. Two discriminators, and
/// padding up to a common length closed only the first.
///
/// Now the burst payload is one for all: Welcome, Commit and relay-target travel as
/// one triple field, and the recipient's role is read by the recipient itself via
/// `target_dest_hash`. Both quantities are equalized.
///
/// The "before" counterfactual is built by the same live builders on the SAME scene — without it
/// "one length" would be indistinguishable from "the scene degenerated".
#[test]
fn the_burst_no_longer_sorts_its_recipients() {
    let inv = real_invite();

    let legacy = legacy_burst_wires(&inv);
    let mut legacy_per_recipient: BTreeMap<[u8; ADDRESS_LEN], Vec<usize>> = BTreeMap::new();
    for (class, dest, wire) in &legacy {
        println!(
            "before {class:>16} → {}: {:>5} bytes",
            hex::encode(dest),
            wire.len()
        );
        legacy_per_recipient
            .entry(*dest)
            .or_default()
            .push(wire.len());
    }
    let legacy_sizes: BTreeSet<usize> = legacy.iter().map(|(_, _, w)| w.len()).collect();
    let legacy_counts: BTreeSet<usize> = legacy_per_recipient.values().map(|v| v.len()).collect();
    println!(
        "before: lengths {}, packets per addressee {legacy_counts:?}",
        legacy_sizes.len()
    );
    assert_eq!(
        legacy_sizes.len(),
        3,
        "the 'before' control must give three different lengths, got {legacy_sizes:?} — the scene degenerated, and there is nothing to compare with"
    );
    assert_eq!(
        legacy_counts,
        BTreeSet::from([1, 2]),
        "the 'before' control must split recipients 1 vs 2, got {legacy_counts:?}"
    );

    let wires = burst_wires(&inv);
    let mut per_recipient: BTreeMap<[u8; ADDRESS_LEN], Vec<usize>> = BTreeMap::new();
    for (class, dest, wire) in &wires {
        println!(
            "after  {class:>15} → {}: {:>5} bytes",
            hex::encode(dest),
            wire.len()
        );
        per_recipient.entry(*dest).or_default().push(wire.len());
    }

    let sizes: BTreeSet<usize> = wires.iter().map(|(_, _, w)| w.len()).collect();
    assert_eq!(
        sizes.len(),
        1,
        "the burst packet lengths differ again ({sizes:?}) — the relay reads the recipient's role from a single size again"
    );

    let counts: BTreeSet<usize> = per_recipient.values().map(|v| v.len()).collect();
    assert_eq!(
        counts,
        BTreeSet::from([1]),
        "packets per recipient: {counts:?}. Each burst recipient must receive EXACTLY one packet — otherwise the count again reveals the newcomer"
    );
    assert_eq!(
        per_recipient.len(),
        2,
        "there must be two burst recipients (newcomer + old member), got {}",
        per_recipient.len()
    );

    // The cost: how much airtime the equalization cost on this scene.
    let before: usize = legacy.iter().map(|(_, _, w)| w.len()).sum();
    let after: usize = wires.iter().map(|(_, _, w)| w.len()).sum();
    println!(
        "volley on air: was {before} B in {} packets, now {after} B in {} packets          (delta {:+} B, {:+} packets)",
        legacy.len(),
        wires.len(),
        after as i64 - before as i64,
        wires.len() as i64 - legacy.len() as i64,
    );
}

/// **Measurement 4: the airtime cost of equalization.** Equalization is not free: the newcomer
/// now also carries a Commit it does not need, but every old member
/// no longer receives a second packet.
///
/// Computed on synthetic artifacts of known length — the input is taken from the neighboring
/// measurement (`wire_group_meta_budget.rs`, `847`/`1803` B for the Welcome and
/// `743`/`1143` B for the Commit at 2 and 6 members). The question here is arithmetic, not
/// MLS, so `GroupRegistry` is not touched: this way the number does not depend on the
/// openmls version.
#[test]
fn the_price_of_equalising_the_burst_is_measured() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = lxmf_dest(&bob);
    let bob_pub = bob.public();
    let carol_dest = bob_dest; // the addressee does not affect the length
    let gid = vec![0x5au8; 16];

    let legacy_air = |w: &[u8], c: &[u8], existing: usize| -> (usize, usize) {
        let welcome = on_the_wire(
            &bob_pub,
            bob_dest,
            &min_lxmf::build_mls_welcome(&alice, bob_dest, 1.0, w).expect("fits the cap"),
        )
        .len();
        let commit = on_the_wire(
            &bob_pub,
            bob_dest,
            &min_lxmf::build_mls_commit(&alice, bob_dest, 1.0, c).expect("fits the cap"),
        )
        .len();
        let relay = on_the_wire(
            &bob_pub,
            bob_dest,
            &min_lxmf::build_mls_welcome_relay(
                &alice,
                bob_dest,
                1.0,
                &carol_dest,
                w,
                &gid,
                &[bob_dest; min_lxmf::WELCOME_FORWARDERS],
            )
            .expect("fits the cap"),
        )
        .len();
        (welcome + existing * (commit + relay), 1 + 2 * existing)
    };
    let burst_air = |w: &[u8], c: &[u8], existing: usize| -> (usize, usize) {
        let one = on_the_wire(
            &bob_pub,
            bob_dest,
            &min_lxmf::build_mls_add_burst(
                &alice,
                bob_dest,
                1.0,
                &carol_dest,
                w,
                &gid,
                c,
                &[bob_dest; min_lxmf::WELCOME_FORWARDERS],
            )
            .expect("fits the cap"),
        )
        .len();
        ((existing + 1) * one, existing + 1)
    };

    // (number of members AFTER the addition, the welcome artifact, the commit artifact)
    let scenes: [(usize, usize, usize); 2] = [(3, 1121, 867), (6, 1803, 1143)];
    let mut deltas = Vec::new();
    for (members, w_len, c_len) in scenes {
        let w = vec![0x11u8; w_len];
        let c = vec![0x33u8; c_len];
        let existing = members - 2;
        let (before_b, before_p) = legacy_air(&w, &c, existing);
        let (after_b, after_p) = burst_air(&w, &c, existing);
        println!(
            "group of {members} members ({existing} existing): was {before_b} B / \
             {before_p} packets, now {after_b} B / {after_p} packets \
             ({:+} B, {:+} packets)",
            after_b as i64 - before_b as i64,
            after_p as i64 - before_p as i64,
        );
        deltas.push((
            members,
            after_b as i64 - before_b as i64,
            after_p as i64 - before_p as i64,
        ));
    }

    // Fewer packets always — that is the mechanism: the second packet per member is gone.
    for (members, _, dp) in &deltas {
        assert!(
            *dp < 0,
            "group {members}: the packet count must become SMALLER, delta {dp}"
        );
    }
    // More bytes — exactly the Commit sent to the newcomer. The cost is named by a number,
    // not by the word "a little": if it has suddenly become negative or grown
    // by an order of magnitude, the premise must be re-read.
    for (members, db, _) in &deltas {
        assert!(
            (0..=1500).contains(db),
            "group {members}: air delta {db} B outside the expected 0..=1500 — \
             re-measure the cost"
        );
    }
}

/// An ordinary 1-1 message as it TRAVELS TODAY: the 1-1 body
/// (`NodeCommand::SendLxmf` with `channel_id_hex == None`) is intercepted in
/// `node_loop` before `handle_command` and goes out via secure MLS over the Link
/// (`handle_send_lxmf_secure_routed`, "NO opportunistic fallback for the 1-1 body"). So on
/// the wire this is a **LINK** packet with `CONTEXT_RATCHET`, not a
/// SINGLE packet to the dest hash.
fn one_to_one_secure_wire(alice: &PrivateIdentity, bob: &PrivateIdentity, n: usize) -> Vec<u8> {
    let lxmf = min_lxmf::build(alice, lxmf_dest(bob), 1.0, &vec![b'a'; n]);
    min_node::sender::build_ratchet_datapacket(&lxmf, &[0x5Au8; 16], 0, 0, &[0x33u8; 64])
}

/// The band of lengths reachable by an ordinary 1-1 message in ONE Link packet.
fn one_to_one_secure_band(alice: &PrivateIdentity, bob: &PrivateIdentity) -> BTreeSet<usize> {
    let ceiling = min_packet::mtu::ORIGINATOR_WIRE_MAX;
    let mut band = BTreeSet::new();
    let mut n = 0usize;
    loop {
        let len = one_to_one_secure_wire(alice, bob, n).len();
        if len > ceiling {
            break;
        }
        band.insert(len);
        n += 1;
    }
    band
}

/// The packet class as the relay reads it: `destination_type` from the flags byte and
/// the `context` byte. Both sit at fixed positions and are not encrypted.
fn wire_class(wire: &[u8]) -> (min_packet::PacketDestinationType, u8) {
    let flags = min_packet::PacketFlags::unpack(wire[0]).expect("own frame: htype 0 or 1");
    let addr_len = match flags.destination_type {
        min_packet::PacketDestinationType::Link => min_packet::link::LINK_ID_LEN,
        _ => ADDRESS_LEN,
    };
    (flags.destination_type, wire[2 + addr_len])
}

/// **Measurement 5: `GROUP-META-SIZE-CLASS-VISIBLE` is incomplete: the class is read
/// from the ZERO BYTE, not from the size.**
///
/// The record says: "group meta is distinguishable from ordinary correspondence by one
/// packet size". Size does distinguish — but here it is the second-strongest
/// signal, and naming it first means choosing a treatment that does not work.
///
/// An ordinary 1-1 message today does NOT travel as a SINGLE packet at all: the 1-1 body
/// is intercepted in `node_loop` (`NodeCommand::SendLxmf` with
/// `channel_id_hex == None` → `handle_send_lxmf_secure_routed`) and goes out as a
/// **Link** packet with `CONTEXT_RATCHET` over secure MLS, fail-closed and without an
/// opportunistic fallback. Group meta goes out via `send_opportunistic` —
/// as a **SINGLE** packet to the dest hash with `CONTEXT_NONE`.
///
/// `destination_type` lies in bits 2-3 of the flags byte, that is, in byte `[0]`
/// of each packet, before any length. The relay separates the two classes without measuring
/// a single size or decrypting a single byte.
///
/// The control arm is mandatory here too: two 1-1 messages of DIFFERENT length
/// must yield the same class — otherwise "class" would be just another
/// name for size.
#[test]
fn the_traffic_class_is_read_from_byte_zero_not_from_the_size() {
    let inv = real_invite();

    let short = one_to_one_secure_wire(&inv.alice, &inv.bob, 1);
    let long = one_to_one_secure_wire(&inv.alice, &inv.bob, 200);
    println!(
        "1-1 secure: {} B and {} B, class {:?} / {:?}",
        short.len(),
        long.len(),
        wire_class(&short),
        wire_class(&long)
    );
    assert_eq!(
        wire_class(&short),
        wire_class(&long),
        "control failed: the 1-1 class changes with length — then it is not a class, \
         but a size under another name"
    );
    assert_eq!(
        wire_class(&short),
        (
            min_packet::PacketDestinationType::Link,
            min_packet::CONTEXT_RATCHET
        ),
        "the 1-1 body must travel as a Link packet with CONTEXT_RATCHET"
    );

    for (class, _, wire) in burst_wires(&inv) {
        let got = wire_class(&wire);
        println!("{class:>16}: {} B, class {got:?}", wire.len());
        assert_eq!(
            got,
            (
                min_packet::PacketDestinationType::Single,
                min_packet::CONTEXT_NONE
            ),
            "{class}: group meta travels as SINGLE/CONTEXT_NONE"
        );
        assert_ne!(
            got,
            wire_class(&short),
            "{class}: the class matches 1-1 — if true, the marker from byte [0] \
             is closed and the note must be rewritten"
        );
    }

    // The same byte separates group meta from the invitation handshake too —
    // they are one class among themselves, and both are not the class of correspondence.
    for (class, wire) in handshake_wires(&inv) {
        assert_eq!(
            wire_class(&wire).0,
            min_packet::PacketDestinationType::Single,
            "{class}: the handshake is also SINGLE"
        );
    }
}

/// **Measurement 6: padding up to the size classes does NOT close the defect, and this is a number,
/// not an opinion.** The alternative from the backlog is rejected here.
///
/// To get into the class of ordinary correspondence, a group meta packet must
/// simultaneously (a) change `destination_type` in byte `[0]` and (b) SHRINK to
/// the band of one Link packet. Padding can only increase the length and does not touch
/// `[0]` at all, so it gives neither (a) nor (b).
///
/// The cost of the only direction that closes both halves is also printed
/// (Resource-over-Link): how many parts each class would require at the working
/// `SDU`. This is an input to the decision, not the decision.
#[test]
fn padding_cannot_move_group_meta_into_the_conversation_class() {
    let inv = real_invite();

    let band = one_to_one_secure_band(&inv.alice, &inv.bob);
    let lo = *band.iter().next().expect("the lane is not empty");
    let hi = *band.iter().next_back().expect("the lane is not empty");
    println!("plain 1-1 band in one Link packet: {lo}..={hi} bytes");
    assert!(
        hi <= min_packet::mtu::ORIGINATOR_WIRE_MAX,
        "the lane ceiling = ORIGINATOR_WIRE_MAX"
    );

    let sdu = min_resource::consts::SDU;
    for (class, _, wire) in burst_wires(&inv) {
        let shrink = wire.len().saturating_sub(hi);
        let parts = wire.len().div_ceil(sdu);
        println!(
            "{class:>16}: {} B ⇒ to reach the band, must DROP {shrink} B; \
             as a Resource at SDU {sdu} — {parts} parts",
            wire.len()
        );
        assert!(
            shrink > 0,
            "{class} suddenly fit into the chat lane — then the probe must be rewritten"
        );
        // Padding increases the length: any result of it is all the more outside the band.
        assert!(
            wire.len() + 1 > hi,
            "{class}: a full packet must stay outside the lane"
        );
    }

    // Control: the SDU itself is not chosen arbitrarily — a part of the Resource on the wire
    // stays within the budget of one packet, otherwise "slicing" would solve nothing.
    assert!(
        sdu <= min_packet::mtu::ORIGINATOR_WIRE_MAX,
        "SDU {sdu} must fit the budget of one packet {}",
        min_packet::mtu::ORIGINATOR_WIRE_MAX
    );
}

/// **Measurement 7: the retry tick — a second site of the same class.**
///
/// `GROUP-BURST-SORTS-RECIPIENTS` was found on the primary burst, but the same
/// sign lived in the `F6 S3` retry as well: a newcomer that had not been acked got the Welcome,
/// an old member that had not been acked got the Commit. One packet per addressee there, but
/// the lengths differed: the second discriminator worked while the first was being fixed.
///
/// An audit by class, not by site: the retry is now assembled as the same single
/// packet as the primary burst (`node_loop`, `retry_burst`), and is measured by the
/// same yardstick.
#[test]
fn the_retry_pair_no_longer_sorts_its_recipients_either() {
    let inv = real_invite();

    // "Before": the retry pair — exactly the two classes the tick built.
    let legacy = legacy_burst_wires(&inv);
    let legacy_retry: Vec<usize> = legacy
        .iter()
        .filter(|(class, _, _)| *class == "welcome→newcomer" || *class == "commit→old")
        .map(|(_, _, w)| w.len())
        .collect();
    assert_eq!(legacy_retry.len(), 2, "the repeat pair — two classes");
    println!(
        "repeat before: {:?} — {} distinct lengths across {} addressee(s)",
        legacy_retry,
        legacy_retry.iter().collect::<BTreeSet<_>>().len(),
        legacy_retry.len()
    );
    assert_eq!(
        legacy_retry.iter().collect::<BTreeSet<_>>().len(),
        2,
        "the 'before' control must give two different lengths — otherwise there is nothing to compare with"
    );

    // "After": both halves of the retry — one and the same packet.
    let now: BTreeSet<usize> = burst_wires(&inv).iter().map(|(_, _, w)| w.len()).collect();
    println!("repeat after:  {now:?}");
    assert_eq!(
        now.len(),
        1,
        "the repeat lengths differ again ({now:?}) — the relay reads the recipient's role again"
    );
}
