// SPDX-License-Identifier: Apache-2.0
//! S-CH4: pure-Rust e2e тонкого клина «Каналы» (read-only broadcast).
//!
//! Связывает S-CH2 (`Destination::group_input` + `GroupSecret`) и S-CH3
//! (авторская подпись, Вариант B — внутри `Token(psk)`-payload'а, app-
//! level, НЕ wire ⇒ python-rns golden неприменим, проверка = инварианты).
//!
//! Честная граница: pure-Rust e2e полностью покрывает крипто/auth-логику
//! (транспорт не нужен). On-device для каналов сейчас НЕ honest-boundary —
//! FFI/UI канала ещё не существует (отдельный поздний слайс); фейковый
//! on-device-шаг не добавил бы доказательной силы.

use min_crypto::{open_channel_message, seal_channel_message, ChannelMsgError, GroupSecret};
use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};

fn channel_fixture() -> (PrivateIdentity, GroupSecret, [u8; ADDRESS_LEN]) {
    let channel_id = PrivateIdentity::generate();
    let dest = Destination::group_input(&channel_id.public(), "min", &["channel", "news"])
        .expect("group_input");
    let secret = GroupSecret::from_bytes(&[0x5Au8; 64]).expect("64B PSK");
    (channel_id, secret, dest.hash)
}

#[test]
fn author_publish_subscriber_receive_roundtrip() {
    let (channel_id, secret, dh) = channel_fixture();
    let author_pub = channel_id.public();

    for payload in [&b""[..], &b"first post"[..], &vec![0xABu8; 4096][..]] {
        let wire = seal_channel_message(&secret, &channel_id, &dh, payload);
        let got = open_channel_message(&secret, &author_pub, &dh, &wire)
            .expect("подписчик обязан открыть валидное сообщение автора");
        assert_eq!(got, payload, "payload round-trip");
    }
}

#[test]
fn wrong_psk_fails_at_aead_layer() {
    let (channel_id, secret, dh) = channel_fixture();
    let wire = seal_channel_message(&secret, &channel_id, &dh, b"secret");

    let other = GroupSecret::from_bytes(&[0x01u8; 64]).unwrap();
    assert!(matches!(
        open_channel_message(&other, &channel_id.public(), &dh, &wire),
        Err(ChannelMsgError::Aead(_))
    ));
}

/// Ядро S-CH3: знание PSK НЕ даёт права писать «от имени канала».
/// Атакующий знает корректный PSK, но подписывает ЧУЖИМ ключом —
/// подписчик проверяет против настоящего pubkey канала ⇒ отказ.
#[test]
fn psk_knowledge_does_not_grant_authorship() {
    let (channel_id, secret, dh) = channel_fixture();
    let attacker = PrivateIdentity::generate();

    // Атакующий запечатывает корректным PSK, но подписывает собой.
    let forged = seal_channel_message(&secret, &attacker, &dh, b"fake announcement");

    // Подписчик знает только настоящий pubkey канала.
    assert!(
        matches!(
            open_channel_message(&secret, &channel_id.public(), &dh, &forged),
            Err(ChannelMsgError::BadAuthorSignature)
        ),
        "сообщение без приватного ключа канала обязано быть отвергнуто"
    );
}

#[test]
fn tampered_ciphertext_rejected() {
    let (channel_id, secret, dh) = channel_fixture();
    let mut wire = seal_channel_message(&secret, &channel_id, &dh, b"payload");
    let n = wire.len();
    wire[n - 1] ^= 0x01; // порча Poly1305-тега

    assert!(matches!(
        open_channel_message(&secret, &channel_id.public(), &dh, &wire),
        Err(ChannelMsgError::Aead(_))
    ));
}

/// dest_hash binding: сообщение, подписанное для канала A, не
/// принимается как сообщение канала B (cross-channel replay).
#[test]
fn cross_channel_replay_rejected() {
    let (channel_id, secret, dh_a) = channel_fixture();
    let dh_b = Destination::group_input(&channel_id.public(), "min", &["channel", "other"])
        .unwrap()
        .hash;
    assert_ne!(dh_a, dh_b, "разные aspects ⇒ разные dest_hash");

    let wire = seal_channel_message(&secret, &channel_id, &dh_a, b"post for A");
    // Та же identity и PSK, но открываем в контексте канала B. S5: dest_hash
    // теперь в AEAD-AAD ⇒ отказ на AEAD-слое (раньше — на подписи; обе привязки
    // живы, AEAD срабатывает первой).
    assert!(
        matches!(
            open_channel_message(&secret, &channel_id.public(), &dh_b, &wire),
            Err(ChannelMsgError::Aead(_))
        ),
        "реплей из другого канала обязан быть отвергнут (dest_hash binding в AAD)"
    );
}
