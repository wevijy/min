// SPDX-License-Identifier: Apache-2.0
//! Сгенерировать полный LRPROOF-пакет детерминированно из pinned ключей.
//!
//! Симулирует responder-side handshake:
//! 1. Получили LinkRequest от initiator'а (его X25519+Ed25519 ephemeral pubs известны).
//! 2. Сами генерируем responder ephemeral X25519 (хотя в этом примере подаём pinned seed).
//! 3. DH: shared = X25519(responder_ephemeral_priv, initiator_x25519_pub).
//! 4. HKDF: derived_key = HKDF-SHA256(shared, salt=link_id, info=b"", length=64).
//! 5. signed_data = link_id || responder_x25519_pub || responder_LONG_TERM_Ed25519_pub || signalling.
//! 6. signature = identity.sign(signed_data) — long-term Ed25519 identity key.
//! 7. lp_bytes = LinkProof.to_bytes().
//!
//! Все промежуточные значения выводятся для cross-test'а с
//! `tests/interop/verify_link_proof.py`.

// Печать в stdout/stderr здесь — НАЗНАЧЕНИЕ файла (бинарь/пример/тест), а не
// отладочный след. Правило «в библиотеке только tracing» (workspace-линт
// print_stdout) к нему не относится, поэтому снято адресно, а не глобально.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use min_crypto::derive_session_key;
use min_identity::{PrivateIdentity, ADDRESS_LEN};
use min_packet::link::{
    compute_link_id, signalling_bytes, signed_data_for_proof, LinkProof, LinkRequest,
    MODE_AES256_CBC, RNS_MTU,
};

fn parse_hex_array<const N: usize>(s: &str, label: &str) -> [u8; N] {
    let bytes = hex::decode(s).unwrap_or_else(|e| panic!("{label} не hex: {e}"));
    assert_eq!(
        bytes.len(),
        N,
        "{label} должен быть {N} байт ({} hex chars), получено {} байт",
        N * 2,
        bytes.len()
    );
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    out
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut dest_hash: Option<String> = None;
    let mut init_x25519: Option<String> = None;
    let mut init_ed25519: Option<String> = None;
    let mut responder_ephemeral_seed: Option<String> = None;
    let mut responder_identity_seed: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--dest-hash" => {
                dest_hash = Some(args[i + 1].clone());
                i += 2;
            }
            "--initiator-x25519-pub" => {
                init_x25519 = Some(args[i + 1].clone());
                i += 2;
            }
            "--initiator-ed25519-pub" => {
                init_ed25519 = Some(args[i + 1].clone());
                i += 2;
            }
            "--responder-ephemeral-seed" => {
                responder_ephemeral_seed = Some(args[i + 1].clone());
                i += 2;
            }
            "--responder-identity-seed" => {
                responder_identity_seed = Some(args[i + 1].clone());
                i += 2;
            }
            other => panic!("неизвестный аргумент {other}"),
        }
    }

    let dest = parse_hex_array::<ADDRESS_LEN>(&dest_hash.expect("--dest-hash"), "--dest-hash");
    let init_xpub = parse_hex_array::<32>(
        &init_x25519.expect("--initiator-x25519-pub"),
        "--initiator-x25519-pub",
    );
    let init_edpub = parse_hex_array::<32>(
        &init_ed25519.expect("--initiator-ed25519-pub"),
        "--initiator-ed25519-pub",
    );
    let resp_eph_seed = parse_hex_array::<64>(
        &responder_ephemeral_seed.expect("--responder-ephemeral-seed"),
        "--responder-ephemeral-seed",
    );
    let resp_id_seed = parse_hex_array::<64>(
        &responder_identity_seed.expect("--responder-identity-seed"),
        "--responder-identity-seed",
    );

    // 1. Восстановить LR и вычислить link_id (одинаково обеими сторонами).
    let lr = LinkRequest {
        destination_hash: dest,
        hops: 0,
        initiator_x25519_pub: init_xpub,
        initiator_ed25519_pub: init_edpub,
        signalling: Some(signalling_bytes(RNS_MTU, MODE_AES256_CBC)),
        restore_marker: None,
        initiator_mlkem_ek: None,
    };
    let link_id = compute_link_id(&lr);

    // 2. Responder ephemeral keypair (используем PrivateIdentity как удобный X25519+Ed25519 контейнер,
    //    хотя ephemeral Ed25519 нам не нужен для proof'а).
    let responder_ephemeral = PrivateIdentity::from_private_bytes(&resp_eph_seed);
    let responder_x25519_pub = responder_ephemeral.public().encryption_pub_bytes();

    // 3. Responder long-term identity (для подписи proof'а через PrivateIdentity::sign).
    let responder_identity = PrivateIdentity::from_private_bytes(&resp_id_seed);
    let responder_long_term_pub = responder_identity.public().to_bytes();
    let mut responder_long_term_ed25519_pub = [0u8; 32];
    responder_long_term_ed25519_pub.copy_from_slice(&responder_long_term_pub[32..]);

    // 4. X25519 DH.
    let shared = responder_ephemeral.diffie_hellman(&init_xpub);
    // 5. HKDF -> derived session key (64 байта для AES256_CBC mode).
    let derived_key = derive_session_key(&shared, &link_id);

    // 6. signed_data + signature (long-term identity sig key).
    let signalling = signalling_bytes(RNS_MTU, MODE_AES256_CBC);
    let signed_data = signed_data_for_proof(
        &link_id,
        &responder_x25519_pub,
        &responder_long_term_ed25519_pub,
        Some(&signalling),
    );
    let signature = responder_identity.sign(&signed_data);

    // 7. Сборка LP wire bytes.
    let lp = LinkProof {
        link_id,
        hops: 0,
        signature,
        responder_x25519_pub,
        signalling: Some(signalling),
        responder_mlkem_ct: None,
        responder_mldsa_sig: None,
    };
    let lp_bytes = lp.to_bytes();

    println!("dest_hash_hex={}", hex::encode(dest));
    println!("init_x25519_pub_hex={}", hex::encode(init_xpub));
    println!("init_ed25519_pub_hex={}", hex::encode(init_edpub));
    println!("link_id_hex={}", hex::encode(link_id));
    println!(
        "responder_x25519_pub_hex={}",
        hex::encode(responder_x25519_pub)
    );
    println!(
        "responder_long_term_ed25519_pub_hex={}",
        hex::encode(responder_long_term_ed25519_pub)
    );
    println!("shared_x25519_hex={}", hex::encode(shared));
    println!("derived_key_hex={}", hex::encode(derived_key));
    println!("signed_data_hex={}", hex::encode(&signed_data));
    println!("signature_hex={}", hex::encode(signature));
    println!("lp_bytes_hex={}", hex::encode(&lp_bytes));
}
