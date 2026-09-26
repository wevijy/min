// SPDX-License-Identifier: Apache-2.0
//! S-GRP1: pure-Rust e2e «дешёвого пути» групп — МНОГОАВТОРСКОЕ
//! сообщение на статическом PSK (без forward secrecy). FS для реальных
//! групп поставлена отдельно — MLS в `min-ratchet`, и этот путь в
//! production не зовётся. Обобщение одноавторского канала (S-CH3): любой
//! участник шлёт, каждое сообщение криптографически атрибутировано.
//!
//! App-level (НЕ wire) ⇒ python-rns golden неприменим, проверка =
//! инварианты. UX (инвайт/QR, контакт-бук «кто это», метка «незнакомец»)
//! = поздний Android/FFI-слайс; здесь только крипто/auth-ядро.

use min_crypto::{open_group_message, seal_group_message, ChannelMsgError, GroupSecret};
use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};

fn group_fixture() -> (GroupSecret, [u8; ADDRESS_LEN]) {
    let owner = PrivateIdentity::generate();
    let dest =
        Destination::group_input(&owner.public(), "min", &["group", "yard"]).expect("group_input");
    let secret = GroupSecret::from_bytes(&[0x7Cu8; 64]).expect("64B PSK");
    (secret, dest.hash)
}

#[test]
fn multi_author_messages_are_attributed_to_sender() {
    let (secret, dh) = group_fixture();
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();

    for (member, text) in [(&alice, &b"alice here"[..]), (&bob, &b"bob too"[..])] {
        let wire = seal_group_message(&secret, member, &dh, text);
        let msg = open_group_message(&secret, &dh, &wire).expect("участник открыл");
        assert_eq!(msg.payload, text);
        // S8c: group-сообщение несёт 64B core sender (ML-DSA в group не нужен —
        // атрибуция по Ed25519/X25519) ⇒ msg.sender unbound; сверяем core-байты,
        // не binding-hash (адрес тут не вычисляется).
        assert_eq!(
            msg.sender.to_bytes(),
            member.public().to_bytes(),
            "получатель обязан узнать РЕАЛЬНОГО отправителя"
        );
    }
    // Разные участники ⇒ разные identity на выходе.
    let wa = seal_group_message(&secret, &alice, &dh, b"x");
    let wb = seal_group_message(&secret, &bob, &dh, b"x");
    let sa = open_group_message(&secret, &dh, &wa).unwrap().sender.hash();
    let sb = open_group_message(&secret, &dh, &wb).unwrap().sender.hash();
    assert_ne!(sa, sb);
}

#[test]
fn empty_and_large_payload_roundtrip() {
    let (secret, dh) = group_fixture();
    let m = PrivateIdentity::generate();
    for payload in [&b""[..], &vec![0x42u8; 8192][..]] {
        let wire = seal_group_message(&secret, &m, &dh, payload);
        assert_eq!(
            open_group_message(&secret, &dh, &wire).unwrap().payload,
            payload
        );
    }
}

#[test]
fn non_member_wrong_psk_cannot_decrypt() {
    let (secret, dh) = group_fixture();
    let m = PrivateIdentity::generate();
    let wire = seal_group_message(&secret, &m, &dh, b"members only");

    let outsider = GroupSecret::from_bytes(&[0x00u8; 64]).unwrap();
    assert!(matches!(
        open_group_message(&outsider, &dh, &wire),
        Err(ChannelMsgError::Aead(_))
    ));
}

// `cannot_impersonate_another_member` и `truncated_inner_rejected` (форджи
// сырого блоба под валидным PSK) перенесены в `group.rs` unit-тесты
// (`aead_forge_tests`): после S5-cutover'а сырой AEAD-seal под групповым
// ключом доступен только через приватный `aead_key` (публичный `token()`
// удалён).

#[test]
fn tampered_ciphertext_rejected() {
    let (secret, dh) = group_fixture();
    let m = PrivateIdentity::generate();
    let mut wire = seal_group_message(&secret, &m, &dh, b"payload");
    let n = wire.len();
    wire[n - 1] ^= 0x01;
    assert!(matches!(
        open_group_message(&secret, &dh, &wire),
        Err(ChannelMsgError::Aead(_))
    ));
}

#[test]
fn cross_group_replay_rejected() {
    let (secret, dh_a) = group_fixture();
    let other_owner = PrivateIdentity::generate();
    let dh_b = Destination::group_input(&other_owner.public(), "min", &["group", "other"])
        .unwrap()
        .hash;
    assert_ne!(dh_a, dh_b);

    let m = PrivateIdentity::generate();
    let wire = seal_group_message(&secret, &m, &dh_a, b"post for group A");
    // S5: dest_hash в AEAD-AAD ⇒ cross-group реплей отвергается на AEAD-слое
    // (раньше — на подписи; обе привязки живы, AEAD срабатывает первой).
    assert!(
        matches!(
            open_group_message(&secret, &dh_b, &wire),
            Err(ChannelMsgError::Aead(_))
        ),
        "реплей сообщения в другую группу обязан быть отвергнут (dest_hash binding в AAD)"
    );
}
