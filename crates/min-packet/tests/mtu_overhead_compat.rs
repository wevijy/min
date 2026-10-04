// SPDX-License-Identifier: Apache-2.0
//! Не-круговая сверка накладных из `min_packet::mtu` с настоящими конвертами
//! `min-crypto` (`PKT-F12`).
//!
//! Константы бюджета живут в `min-packet`, а криптография — слоем выше по
//! графу зависимостей (`min-crypto` здесь только dev-dep), поэтому внутри
//! модуля они неизбежно литералы. Литерал, который никто не сверяет, — ровно
//! тот механизм, которым `440` пережил миграцию `ADDRESS_LEN` 16 → 24. Здесь
//! он сверяется не с формулой, а с длиной РЕАЛЬНО собранного конверта.

use min_crypto::aead::AEAD_MIN_WIRE_LEN;
use min_crypto::{encrypt, pair_envelope, seal_link, LINK_DIR_INITIATOR};
use min_identity::PrivateIdentity;
use min_packet::mtu;

#[test]
fn aead_overhead_matches_min_crypto() {
    assert_eq!(mtu::AEAD_WIRE_OVERHEAD, AEAD_MIN_WIRE_LEN);
}

/// TASK-170 §3.3: the parse floor of an open pair ack is its real length.
#[test]
fn pair_ack_len_matches_min_crypto() {
    assert_eq!(mtu::PAIR_ACK_LEN, pair_envelope::PAIR_ACK_LEN);
    assert_eq!(
        pair_envelope::pair_ack(&[0x5E; 32]).len(),
        mtu::PAIR_ACK_LEN
    );
}

/// TASK-170 §4: the budget is the v3 one-packet envelope under a pair.
#[test]
fn single_envelope_overhead_matches_the_pair_envelope() {
    let recipient = PrivateIdentity::generate();
    for plain_len in [0usize, 1, 127, mtu::ENCRYPTED_MDU] {
        let plain = vec![0x5Au8; plain_len];
        let envelope = pair_envelope::seal(&recipient.public(), &[0x5E; 32], &plain);
        assert_eq!(
            envelope.len() - plain_len,
            mtu::SINGLE_ENVELOPE_OVERHEAD,
            "накладные SINGLE-конверта разъехались с mtu::SINGLE_ENVELOPE_OVERHEAD"
        );
    }
}

/// The classic envelope, until step 6 removes it, fits the same budget.
#[test]
fn the_classic_envelope_fits_the_single_budget() {
    let recipient = PrivateIdentity::generate();
    let plain = vec![0x5Au8; mtu::ENCRYPTED_MDU];
    let envelope = encrypt(&recipient.public(), &plain);
    assert!(envelope.len() - plain.len() <= mtu::SINGLE_ENVELOPE_OVERHEAD);
}

#[test]
fn link_envelope_overhead_matches_seal_link() {
    let base = [0x11u8; 64];
    let link_id = [0x22u8; 16];
    for plain_len in [0usize, 1, 431] {
        let plain = vec![0x5Au8; plain_len];
        let wire = seal_link(&base, &link_id, LINK_DIR_INITIATOR, 0x00, &plain);
        assert_eq!(
            wire.len() - plain_len,
            mtu::LINK_ENVELOPE_OVERHEAD,
            "накладные Link-конверта разъехались с mtu::LINK_ENVELOPE_OVERHEAD"
        );
    }
}
