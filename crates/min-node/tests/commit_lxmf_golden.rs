// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F6 S1 golden round-trip: реальный MLS Commit из
//! `min_ratchet::Session::add_member()` едет туда-обратно через
//! `min_lxmf::build_mls_commit` / `parse` byte-в-byte.
//!
//! Зачем: F6 в min-lxmf тестируется здесь end-to-end с реальной
//! группой (Alice добавляет Bob — получаем `WelcomeArtifacts.commit`
//! который надо разослать всем existing-members). Запинивает:
//! (a) реальный Commit под ciphersuite
//! `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` укладывается
//! в [`min_lxmf::MAX_COMMIT_BYTES`]; (b) wire-роундтрип не повреждает
//! Commit bytes; (c) regression — builders без commit байт-идентичны
//! прежним.

use min_identity::ADDRESS_LEN;
use min_identity::{Destination, PrivateIdentity};
use min_lxmf::{build, build_mls_commit, parse, verify, MAX_COMMIT_BYTES};
use min_ratchet::{Identity, Session};

fn lxmf_dest(identity: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&identity.public(), "lxmf", &["delivery"])
        .expect("destination")
        .hash
}

#[test]
fn commit_roundtrip_with_real_commit_bytes() {
    let alice_min = PrivateIdentity::generate();
    let bob_min = PrivateIdentity::generate();
    let carol_min = PrivateIdentity::generate();
    let carol_dest = lxmf_dest(&carol_min);

    // Alice создаёт группу {alice}, добавляет Bob → real Commit для рассылки
    // existing-members (изначально только Alice, но Commit сериализуется по
    // тому же tls-codec независимо от audience — S1 не делает fan-out, лишь
    // проверяет wire-роундтрип).
    let alice_id = Identity::from_min_identity(&alice_min).expect("alice mls");
    let bob_id = Identity::from_min_identity(&bob_min).expect("bob mls");
    let bob_kp = bob_id.keypackage().expect("bob kp");

    let mut alice_session = Session::create_group(alice_id).expect("create_group");
    let artifacts = alice_session.add_member(&bob_kp).expect("add_member");
    let commit_bytes = artifacts.commit;

    // Запинить: реальный Commit укладывается в cap. Защита от регрессии,
    // если будущая версия OpenMLS / extensions раздует Commit framing.
    assert!(
        (commit_bytes.len() as u64) <= MAX_COMMIT_BYTES,
        "реальный Commit ({} байт) > cap ({}) — пересмотреть cap или \
         перевести Commit fan-out на Resource-over-Link",
        commit_bytes.len(),
        MAX_COMMIT_BYTES,
    );

    // Wire round-trip (Alice → Carol, как если бы Carol была existing-member
    // получающим Commit; в S1 — чистый codec, S2 fan-out drive'ит per-member).
    let wire = build_mls_commit(&alice_min, carol_dest, 42.0, &commit_bytes).expect("fits the cap");
    let parsed = parse(&wire).expect("parse commit");
    verify(&parsed, &alice_min.public(), &wire).expect("alice sig");

    // Plaintext-поля пустые (commit едет в fields[0xFD], не в content).
    assert!(parsed.title.is_empty(), "title пусто");
    assert!(parsed.content.is_empty(), "content пусто");
    assert!(!parsed.kp_request);
    assert!(parsed.kp_response.is_none());
    assert!(parsed.mls_welcome.is_none());
    assert!(parsed.group_msg.is_none());

    let got = parsed.mls_commit.as_ref().expect("mls_commit present");
    assert_eq!(got, &commit_bytes, "byte-exact commit roundtrip");
}

/// `GROUP-SIZE-CEILING-IS-SILENT`: требование перевёрнуто. Тест звался
/// `commit_oversized_dropped_silently` и защищал молчание: sender за cap'ом
/// получал валидный пустой meta-LXMF и никакого сигнала. Теперь отказ
/// назван, и назван он на стороне отправителя, а не на wire'е.
#[test]
fn commit_oversized_is_refused_with_its_numbers() {
    let me = PrivateIdentity::generate();
    let peer_dest = lxmf_dest(&PrivateIdentity::generate());
    let huge = vec![0xCDu8; (min_lxmf::MAX_COMMIT_CARRIED_BYTES + 1) as usize];
    let err = build_mls_commit(&me, peer_dest, 1.0, &huge).expect_err("must refuse");
    assert_eq!(
        err,
        min_lxmf::GroupMetaTooLarge::Commit {
            len: huge.len(),
            cap: min_lxmf::MAX_COMMIT_CARRIED_BYTES,
        },
    );
}

#[test]
fn commit_max_cap_accepted() {
    // На границе cap (ровно MAX_COMMIT_BYTES) — должно пройти.
    let me = PrivateIdentity::generate();
    let peer_dest = lxmf_dest(&PrivateIdentity::generate());
    let c_bytes: Vec<u8> = vec![0x66; MAX_COMMIT_BYTES as usize];
    let wire = build_mls_commit(&me, peer_dest, 1.0, &c_bytes).expect("fits the cap");
    let parsed = parse(&wire).expect("parse");
    assert_eq!(parsed.mls_commit.as_deref(), Some(c_bytes.as_slice()));
}

#[test]
fn builds_without_commit_remain_byte_identical() {
    // Regression: все прежние builders без mls_commit остаются byte-id —
    // wire НЕ должен содержать новый ключ если поле не запрошено.
    let alice = PrivateIdentity::generate();
    let bob_dest = lxmf_dest(&PrivateIdentity::generate());
    let wire = build(&alice, bob_dest, 1.0, b"hello");
    assert!(
        !wire.windows(14).any(|s| s == b"min:mls_commit"),
        "regular build() не должен включать min:mls_commit"
    );
}
