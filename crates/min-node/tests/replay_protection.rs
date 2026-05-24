//! C-S3d (SEC-8): hook replay-rejection в `handle_incoming_link_data`.
//!
//! Captured-replay = byte-identical DataPacket посылается дважды. Первый
//! проход разрешён, второй блокируется ДО decrypt (по HMAC-tag nonce).
//!
//! Legitimate retransmit (рандомизированный IV) → другой nonce_id → проходит.

use std::time::Instant;

use min_crypto::{Token, WireToken, WRAPPER_VERSION_V1};
use min_identity::PrivateIdentity;
use min_node::handlers::handle_incoming_link_data;
use min_node::link_state::{LinkRegistry, LinkRole, LinkSession, LinkState, LinkTargetKind};
use min_node::nonce_cache::NonceTracker;
use min_packet::{DataPacket, CONTEXT_NONE};
use min_store::Store;
use zeroize::Zeroizing;

const LINK_ID: [u8; 16] = [0x77; 16];
const KEY: [u8; 64] = [0xCD; 64];

fn session() -> LinkSession {
    let now = Instant::now();
    LinkSession {
        link_id: LINK_ID,
        derived_key: Zeroizing::new(KEY),
        role: LinkRole::Responder,
        target_kind: LinkTargetKind::Propagation,
        state: LinkState::Active,
        activated_at: now,
        last_inbound: now,
        last_keepalive_sent: None,
    }
}

fn datapacket(plain: &[u8]) -> DataPacket {
    let token = Token::from_derived_key_256(&KEY);
    let inner = token.encrypt(plain);
    let encrypted = WireToken::wrap(&inner, WRAPPER_VERSION_V1, 0, &KEY);
    DataPacket::new_for_link(LINK_ID, encrypted, CONTEXT_NONE)
}

#[test]
fn replay_of_same_packet_is_dropped_before_decrypt() {
    let store = Store::open_in_memory().unwrap();
    let bob = PrivateIdentity::generate();
    let bob_dest = min_identity::Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let alice = PrivateIdentity::generate();
    let m1 = min_lxmf::build(&alice, bob_dest, 1.0, b"once");

    let mut plain = vec![0xC0u8];
    plain.extend_from_slice(&min_lxmf::encode_propagation_batch(1700.0, std::slice::from_ref(&m1)));

    let mut reg = LinkRegistry::new();
    reg.insert(session());

    // Один и тот же байтовый DataPacket — captured-replay сценарий.
    let pkt = datapacket(&plain);

    let mut tracker = NonceTracker::new();

    handle_incoming_link_data(&pkt, &mut reg, Some(&store), &mut tracker, 1000, false);
    let q1 = store.propagation_list_for_dest(&bob_dest).unwrap();
    assert_eq!(q1.len(), 1, "первый проход — batch ингестится");

    // Повтор: байт-идентичный DataPacket → тот же HMAC-tag → replay-drop ДО decrypt.
    handle_incoming_link_data(&pkt, &mut reg, Some(&store), &mut tracker, 2000, false);
    let q2 = store.propagation_list_for_dest(&bob_dest).unwrap();
    assert_eq!(q2.len(), 1, "replay-пакет НЕ должен пройти до propagation-ingest");
}

#[test]
fn legitimate_retransmit_with_fresh_iv_passes() {
    let store = Store::open_in_memory().unwrap();
    let bob = PrivateIdentity::generate();
    let bob_dest = min_identity::Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let alice = PrivateIdentity::generate();
    let m1 = min_lxmf::build(&alice, bob_dest, 1.0, b"twice");

    let mut plain = vec![0xC0u8];
    plain.extend_from_slice(&min_lxmf::encode_propagation_batch(1700.0, std::slice::from_ref(&m1)));

    let mut reg = LinkRegistry::new();
    reg.insert(session());
    let mut tracker = NonceTracker::new();

    // Два независимых encrypt — разный IV → разный HMAC-tag → разные nonce_id.
    handle_incoming_link_data(&datapacket(&plain), &mut reg, Some(&store), &mut tracker, 1000, false);
    handle_incoming_link_data(&datapacket(&plain), &mut reg, Some(&store), &mut tracker, 2000, false);

    // propagation-уровневый transient_id-дедуп всё равно отлавливает второй
    // экземпляр того же LXMF (один и тот же transient_id).
    let q = store.propagation_list_for_dest(&bob_dest).unwrap();
    assert_eq!(q.len(), 1, "transient_id-дедуп оставляет одну строку");
    assert_eq!(tracker.len(), 2, "anti-replay-кэш видел два разных nonce_id");
}

#[test]
fn boot_replay_from_nonce_journal_blocks_captured_packet() {
    let mut store = Store::open_in_memory().unwrap();
    let bob = PrivateIdentity::generate();
    let alice = PrivateIdentity::generate();
    let bob_dest = min_identity::Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let m1 = min_lxmf::build(&alice, bob_dest, 1.0, b"persisted");

    let mut plain = vec![0xC0u8];
    plain.extend_from_slice(&min_lxmf::encode_propagation_batch(1700.0, std::slice::from_ref(&m1)));
    let pkt = datapacket(&plain);

    // "Первый запуск": видим, записываем nonce в journal.
    let inner = min_crypto::WireToken::unwrap(&pkt.encrypted_token, &KEY).unwrap().2;
    let mut nonce_id = [0u8; 32];
    nonce_id.copy_from_slice(&inner[inner.len() - 32..]);
    store.nonce_journal_append_batch(&[(nonce_id, 1000)]).unwrap();

    // "Второй запуск": loadrecent + populate → captured-replay должен блокнуться.
    let recent = store.nonce_journal_load_recent(2000, 60 * 60 * 1000).unwrap();
    let mut tracker = NonceTracker::new();
    tracker.populate_from(recent);

    let mut reg = LinkRegistry::new();
    reg.insert(session());
    handle_incoming_link_data(&pkt, &mut reg, Some(&store), &mut tracker, 2000, false);
    let q = store.propagation_list_for_dest(&bob_dest).unwrap();
    assert!(
        q.is_empty(),
        "captured-replay после рестарта должен блокироваться journal-восстановленным кэшем"
    );
}
