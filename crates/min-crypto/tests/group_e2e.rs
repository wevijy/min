//! S-GRP1: pure-Rust e2e «дешёвого пути» групп — МНОГОАВТОРСКОЕ
//! сообщение на статическом PSK (без forward secrecy; FS = `[RATCHET-1]`,
//! отдельный милстоун). Обобщение одноавторского канала (S-CH3): любой
//! участник шлёт, каждое сообщение криптографически атрибутировано.
//!
//! App-level (НЕ wire) ⇒ python-rns golden неприменим, проверка =
//! инварианты. UX (инвайт/QR, контакт-бук «кто это», метка «незнакомец»)
//! = поздний Android/FFI-слайс; здесь только крипто/auth-ядро.

use min_crypto::{
    open_group_message, seal_group_message, ChannelMsgError, GroupSecret,
};
use min_identity::{Destination, PrivateIdentity};

fn group_fixture() -> (GroupSecret, [u8; 16]) {
    let owner = PrivateIdentity::generate();
    let dest = Destination::group_input(&owner.public(), "min", &["group", "yard"])
        .expect("group_input");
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
        assert_eq!(
            msg.sender.hash(),
            member.public().hash(),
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
        assert_eq!(open_group_message(&secret, &dh, &wire).unwrap().payload, payload);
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
        Err(ChannelMsgError::Token(_))
    ));
}

/// Нельзя пере-навесить сообщение на другого участника: атакующий знает
/// PSK, подставляет pubkey Боба, но не владеет его приватным ключом ⇒
/// подпись под Bob_pub невалидна.
#[test]
fn cannot_impersonate_another_member() {
    let (secret, dh) = group_fixture();
    let bob = PrivateIdentity::generate();

    // Блоб «от Боба» с мусорной подписью, зашифрован валидным PSK.
    let mut inner = Vec::new();
    inner.extend_from_slice(&bob.public().to_bytes()); // sender_pub = Bob
    inner.extend_from_slice(&[0u8; 64]); // подпись, которой Боб не давал
    inner.extend_from_slice(b"i am totally bob");
    let forged = secret.token().encrypt(&inner);

    assert!(
        matches!(
            open_group_message(&secret, &dh, &forged),
            Err(ChannelMsgError::BadAuthorSignature)
        ),
        "сообщение без валидной подписи заявленного отправителя — отказ"
    );
}

#[test]
fn tampered_ciphertext_rejected() {
    let (secret, dh) = group_fixture();
    let m = PrivateIdentity::generate();
    let mut wire = seal_group_message(&secret, &m, &dh, b"payload");
    let n = wire.len();
    wire[n - 1] ^= 0x01;
    assert!(matches!(
        open_group_message(&secret, &dh, &wire),
        Err(ChannelMsgError::Token(_))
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
    assert!(
        matches!(
            open_group_message(&secret, &dh_b, &wire),
            Err(ChannelMsgError::BadAuthorSignature)
        ),
        "реплей сообщения в другую группу обязан быть отвергнут (dest_hash binding)"
    );
}

#[test]
fn truncated_inner_rejected() {
    let (secret, dh) = group_fixture();
    // Внутренний блоб короче 128-байт префикса (sender_pub64 ‖ sig64).
    let short = secret.token().encrypt(&[0u8; 100]);
    assert!(matches!(
        open_group_message(&secret, &dh, &short),
        Err(ChannelMsgError::TooShort(100))
    ));
}
