//! `RESTORE-MARKER-BROADCASTS-MLS-EPOCH-IN-CLEAR` (P2).
//!
//! Красная рука ДО фикса: `restore_marker` в restore-LR был детерминированной
//! функцией одного `StateFingerprint` — два вызова `build_restore_link_request`
//! с ОДНИМ И ТЕМ ЖЕ persisted-state (= одна пара, реконнект на том же epoch'е)
//! отдавали байт-в-байт одинаковый маркер на проводе. Пассивный наблюдатель,
//! видящий LR как broadcast, коррелирует реконнекты одной пары по этому
//! неизменному значению — та самая анонимность, которую должна давать
//! эфемерность инициатора (`link_initiator.rs:101`), маркер отменял.
//!
//! Лечение (см. `CONTINUITY.md` §Open backlog, запись
//! `RESTORE-MARKER-BROADCASTS-MLS-EPOCH-IN-CLEAR`, блок «Волна 4, рука K» +
//! это лечение руки N): инициатор на каждой попытке генерит свежие 16 байт
//! `salt` и шлёт `blinded = SHA-256(fingerprint‖salt)[:16]` вместо голого
//! fingerprint'а. Два реконнекта одной пары теперь дают РАЗНЫЕ байты.
//!
//! Второй тест в этом файле — что ответчик по-прежнему находит свою сессию
//! (иначе фикс ломает restore): гонялся ДО фикса тоже (как baseline).
#![allow(clippy::print_stdout)]

use min_identity::{PrivateIdentity, ADDRESS_LEN};
use min_node::link_initiator::build_restore_link_request;
use min_node::link_restore::{resolve_restore_marker, RestoreOutcome};
use min_ratchet::{Identity, Session, StateFingerprint};
use min_store::mls_state::MlsStateIndex;
use min_store::Store;

/// Живая 1:1 MLS-сессия (Alice+Bob через Welcome) — как в `link_restore.rs`'s
/// собственных тестах (`pair_synced_sessions`).
fn pair_synced_sessions() -> (Session, Session) {
    let alice = Identity::new(b"alice").unwrap();
    let bob = Identity::new(b"bob").unwrap();
    let bob_kp = bob.keypackage().unwrap();
    let mut alice_session = Session::create_group(alice).unwrap();
    let artifacts = alice_session.add_member(&bob_kp).unwrap();
    let bob_session = Session::join_from_welcome(bob, &artifacts.welcome).unwrap();
    assert_eq!(
        alice_session.state_fingerprint(),
        bob_session.state_fingerprint()
    );
    (alice_session, bob_session)
}

/// Красная рука: N реконнектов одной пары на одном epoch'е — сколько из них
/// байт-в-байт совпали с первым. До фикса: N-1 из N-1 (детерминированная
/// функция от неизменного входа). После фикса: 0.
#[test]
fn restore_marker_wire_bytes_differ_across_reconnects() {
    let peer = PrivateIdentity::generate();
    let peer_pub = peer.public().to_bytes();
    let dest = [0x11u8; ADDRESS_LEN];
    let fp = StateFingerprint {
        epoch: 7,
        fingerprint: [0x42u8; 16],
    };

    // ВАЖНО: сравниваем ИМЕННО `restore_marker`, а не весь `lr.to_bytes()`.
    // Первая версия этого теста сравнивала whole-wire LR и молча получала
    // 0 коллизий ДО фикса — но по неверной причине: LR несёт ещё и свежий
    // эфемерный x25519/ed25519 инициатора (`link_initiator.rs:101`,
    // `PrivateIdentity::generate()` на каждый вызов), который и так меняется
    // каждый реконнект и маскирует то, что маркер внутри не менялся вовсе.
    // Изолированное сравнение поля — то же самое разделение, что в замере
    // волны 3 (`LR len=118 marker_at=Some(94) needle_len=24`: 64/118 байт —
    // это как раз обе pubkey, а маркер среди них не движется).
    const RECONNECTS: usize = 8;
    let mut markers = Vec::with_capacity(RECONNECTS);
    for _ in 0..RECONNECTS {
        let built = build_restore_link_request(dest, peer_pub, fp);
        markers.push(built.lr.restore_marker.expect("restore-LR несёт marker"));
    }
    let first = markers[0];
    let collisions = markers[1..].iter().filter(|m| **m == first).count();
    println!("MARKER_RECONNECTS={RECONNECTS} MARKER_COLLISIONS_WITH_FIRST={collisions}");
    assert_eq!(
        collisions,
        0,
        "restore-marker байт-в-байт совпал на {collisions} из {} реконнектов \
         с первым — коррелятор всё ещё на проводе",
        RECONNECTS - 1
    );
    // Литерал-трипвайр (maintainer, замечание 2): полное struct-равенство маркеров
    // прошло бы и на фиксированной соли, если бы `blinded` каким-то другим
    // путём отличался при неизменном salt'е — эта проверка изолированно
    // требует, чтобы САМА соль была свежей на каждом вызове, а не только
    // производный `blinded`.
    assert_ne!(
        markers[0].salt, markers[1].salt,
        "salt должен быть свежим на КАЖДОМ вызове — иначе несцепляемость \
         держится случайно, а не по построению"
    );
}

/// Не-регрессия: ответчик по-прежнему находит свою сессию по маркеру.
/// Гонялась ДО фикса (baseline — уже проходит на старом коде) И после
/// (доказательство, что anti-correlation фикс не сломал matching).
#[test]
fn responder_still_resolves_matching_marker() {
    let (alice_session, bob_session) = pair_synced_sessions();
    let bob_fp = bob_session.state_fingerprint();

    let mut store = Store::open_in_memory().unwrap();
    let peer_cred = b"bob-credpk-unlinkable-test";
    store
        .mls_state_save(
            peer_cred,
            &alice_session.snapshot().unwrap(),
            Some(MlsStateIndex {
                epoch: alice_session.state_fingerprint().epoch,
                fingerprint: alice_session.state_fingerprint().fingerprint,
            }),
        )
        .unwrap();

    let peer = PrivateIdentity::generate();
    let built = build_restore_link_request([0x22u8; ADDRESS_LEN], peer.public().to_bytes(), bob_fp);
    let marker = built.lr.restore_marker.expect("restore-LR несёт marker");

    let (outcome, cost) = resolve_restore_marker(&marker, &store);
    match outcome {
        RestoreOutcome::Match {
            peer_credential_pk, ..
        } => {
            assert_eq!(peer_credential_pk, peer_cred);
        }
        RestoreOutcome::NoMatch => panic!("expected Match: ответчик не нашёл свою сессию"),
    }
    println!(
        "MARKER_MATCH_ROWS_EXAMINED={} MARKER_MATCH_BLOBS_UNSEALED={} MARKER_MATCH_SESSIONS_DECODED={}",
        cost.rows_examined, cost.blobs_unsealed, cost.sessions_decoded
    );
}
