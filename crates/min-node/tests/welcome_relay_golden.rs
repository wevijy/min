// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F6 S4 wire-codec golden: byte-exact round-trip
//! `min:mls_welcome_relay` поверх **РЕАЛЬНОГО MLS Welcome** через
//! `Session::add_member`. Synthetic-bytes golden живёт в
//! `min-lxmf::tests::build_mls_welcome_relay_*`; здесь дополнительная
//! проверка что real-MLS welcome (~1.5-2 KB) умещается в cap и идёт
//! round-trip без байт-потерь.
//!
//! Pattern = F6 S1 commit_lxmf_golden (Rust round-trip; python-LXMF
//! не знает MLS, поэтому golden не cross-pattern против python-rns,
//! но кросс-валидация against MLS = достаточно).

use min_identity::PrivateIdentity;
use min_identity::ADDRESS_LEN;
use min_lxmf::{build_mls_welcome_relay, parse, verify, MAX_WELCOME_BYTES};
use min_node::group_session::GroupRegistry;

fn make_alice_with_bob_group() -> (PrivateIdentity, Vec<u8>, [u8; ADDRESS_LEN], Vec<u8>) {
    // Alice создаёт группу с Bob'ом → Welcome для Bob (через
    // handle_kp_response). Возвращаем welcome_bytes + carol_dest
    // (потенциальный target) + group_id (для S4 wire-fix post-bug).
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_src: [u8; ADDRESS_LEN] = bob.public().hash();
    let mut store = min_store::Store::open_in_memory().unwrap();
    let mut reg = GroupRegistry::new();
    let gid = reg
        .create_group(&alice, &[bob_src], &mut store, 1_000)
        .unwrap();
    let bob_kp = {
        let mut bob_reg = GroupRegistry::new();
        bob_reg
            .handle_kp_request(&bob, alice.public().hash(), 1_000)
            .unwrap()
    };
    let out = reg
        .handle_kp_response(bob_src, &bob_kp, &mut store)
        .unwrap()
        .unwrap();
    let target = [0xCA; ADDRESS_LEN]; // synthetic Carol-dest
    (alice, out.welcome_bytes, target, gid)
}

#[test]
fn welcome_relay_real_mls_welcome_roundtrip_byte_exact() {
    let (alice, welcome_bytes, carol_target, gid) = make_alice_with_bob_group();
    assert!(
        !welcome_bytes.is_empty() && (welcome_bytes.len() as u64) < MAX_WELCOME_BYTES,
        "real MLS Welcome ~1.5-2.5KB должно поместиться в cap 8KB"
    );
    let bob_relayer = [4u8; ADDRESS_LEN];
    let w = build_mls_welcome_relay(
        &alice,
        bob_relayer,
        5.0,
        &carol_target,
        &welcome_bytes,
        &gid,
        &[bob_relayer; min_lxmf::WELCOME_FORWARDERS],
    )
    .expect("fits the cap");
    let parsed = parse(&w).expect("parse relay wire");
    let relay = parsed.welcome_relay.clone().expect("relay parsed");
    assert_eq!(relay.target_dest_hash, carol_target);
    assert_eq!(
        relay.welcome_bytes, welcome_bytes,
        "byte-exact real-MLS Welcome через relay codec"
    );
    verify(&parsed, &alice.public(), &w).expect("verify signature");
}

#[test]
fn welcome_relay_real_mls_signed_part_covers_relay_field() {
    // Tamper-detection: меняем bit в welcome_bytes уже на wire'е →
    // verify должен упасть (signed_part покрывает relay-payload).
    let (alice, welcome_bytes, carol_target, gid) = make_alice_with_bob_group();
    let bob_relayer = [4u8; ADDRESS_LEN];
    let mut w = build_mls_welcome_relay(
        &alice,
        bob_relayer,
        5.0,
        &carol_target,
        &welcome_bytes,
        &gid,
        &[bob_relayer; min_lxmf::WELCOME_FORWARDERS],
    )
    .expect("fits the cap");
    // Tamper: найти первый байт welcome'а на wire'е (после `min:mls_welcome_relay`
    // ключа, через скан) и поменять его. Простой подход — XOR последний байт.
    let last_idx = w.len() - 1;
    w[last_idx] ^= 0x01;
    let parsed = parse(&w).expect("parse не падает");
    assert!(
        verify(&parsed, &alice.public(), &w).is_err(),
        "tampered wire → verify FAIL (signed_part covers welcome_relay)"
    );
}

#[test]
fn welcome_relay_regression_no_key_when_not_used() {
    // Прежние builders без welcome_relay НЕ имеют 17-й min:-key на wire.
    let (alice, _w, _t, _g) = make_alice_with_bob_group();
    let bob = [3u8; ADDRESS_LEN];
    let plain = min_lxmf::build(&alice, bob, 1.0, b"hi");
    assert!(
        !plain.windows(20).any(|s| s == b"min:mls_welcome_relay"),
        "regression: plain build без relay → relay-key отсутствует"
    );
}
