//! A-S1-persist-startup-wiring S3a: pure-functional decision-layer для
//! responder-стороны restore-LR. Безопасная политика wire-молчания при
//! отсутствии match'а (по решению/advisor 2026-05-28).
//!
//! ## Контракт
//!
//! Initiator кладёт [`RestoreMarker`] (epoch + fingerprint) в LR. Responder
//! принимает решение через [`resolve_restore_marker`]:
//! - **Match** — fingerprint совпадает с одним из persisted MLS-state'ов
//!   responder'а → отвечать LP, resume'ить session без `BUNDLE_REQUEST`.
//! - **DriftDetected** — есть persisted session с **same epoch** но разной
//!   fingerprint → MLS-state разъехался (orphan Commit). **Silent на wire**,
//!   но emit `NodeEvent::SessionDesyncDetected` в UI для reset-prompt'а.
//! - **NoMatch** — нет совпадения ни по match'у, ни по epoch-drift'у → silent
//!   drop, initiator fallback'нётся на vanilla-LR по LP-timeout'у (или vanilla
//!   peer отвергнет 88/91 payload как `BadPayloadLen` — тот же путь).
//!
//! Scope v1: только 1:1-сессии из `mls_state`; groups (см. `mls_groups`)
//! изолированы своей таблицей и в lookup'е не участвуют.

use min_packet::link::RestoreMarker;
use min_ratchet::Session;
use min_store::Store;

/// Decision-результат [`resolve_restore_marker`]. Caller (node_loop / S3b)
/// решает что делать с `Session` (`Match`) и какой `NodeEvent` эмитить
/// (`DriftDetected`).
pub enum RestoreOutcome {
    /// Один из persisted session'ов совпал по `(epoch, fingerprint)`.
    /// Caller resume'ит session без `BUNDLE_REQUEST`. `peer_credential_pk`
    /// = ключ в `mls_state` (= identifier пира в Min: dest_hash 16B либо
    /// long-term Ed25519 pubkey hash — какой использовался при save).
    ///
    /// `Session` обёрнута в `Box` — её размер ~1.6 KB, иначе enum раздуется
    /// и каждый эмитимый `RestoreOutcome::NoMatch` стоит heap-объёма.
    Match {
        peer_credential_pk: Vec<u8>,
        session: Box<Session>,
    },
    /// Same-epoch найдено, но fingerprint расходится — drift-сигнал.
    /// **Silent на wire** (LP НЕ отправляется); caller эмитит
    /// `NodeEvent::SessionDesyncDetected` для UI-prompt'а автору.
    DriftDetected {
        peer_credential_pk: Vec<u8>,
        peer_epoch: u64,
        own_epoch: u64,
    },
    /// Нет ни match'а, ни same-epoch-кандидата → silent drop, initiator
    /// fallback'ится на vanilla-LR по timeout'у. Сюда же попадает
    /// `Store::Locked` / битый snapshot — fail-closed.
    NoMatch,
}

impl std::fmt::Debug for RestoreOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `Session` не реализует Debug (private MLS storage). Элидируем тело.
        match self {
            RestoreOutcome::Match {
                peer_credential_pk, ..
            } => f
                .debug_struct("Match")
                .field("peer_credential_pk", peer_credential_pk)
                .field("session", &"<Session>")
                .finish(),
            RestoreOutcome::DriftDetected {
                peer_credential_pk,
                peer_epoch,
                own_epoch,
            } => f
                .debug_struct("DriftDetected")
                .field("peer_credential_pk", peer_credential_pk)
                .field("peer_epoch", peer_epoch)
                .field("own_epoch", own_epoch)
                .finish(),
            RestoreOutcome::NoMatch => f.write_str("NoMatch"),
        }
    }
}

/// Pure-функция: пройти по всем `mls_state.credential_pk`, восстановить
/// session, сравнить с маркером.
///
/// Cost: O(N) восстановлений Session (HKDF + storage rebuild) при каждом
/// incoming restore-LR. Для типичного Min-узла (<100 контактов) ОК.
/// При >>1000 — миграция: добавить колонки `epoch`/`fingerprint` в
/// `mls_state`, SELECT по match'у (carry [A-S1-fingerprint-column], не
/// блокирует v1).
///
/// Приоритет: первый Match wins; если match'а нет — first same-epoch row
/// становится `DriftDetected`. Порядок iteration'а определяется
/// [`Store::mls_state_list_credentials`] (DESC по updated_at_ms).
pub fn resolve_restore_marker(marker: &RestoreMarker, store: &Store) -> RestoreOutcome {
    let creds = match store.mls_state_list_credentials() {
        Ok(c) => c,
        Err(_) => return RestoreOutcome::NoMatch,
    };
    let mut drift_candidate: Option<(Vec<u8>, u64)> = None;
    for cred_pk in creds {
        let row = match store.mls_state_load(&cred_pk) {
            Ok(Some(r)) => r,
            _ => continue,
        };
        let sess = match Session::from_snapshot(&row.blob) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let fp = sess.state_fingerprint();
        if fp.epoch == marker.epoch && fp.fingerprint == marker.fingerprint {
            return RestoreOutcome::Match {
                peer_credential_pk: cred_pk,
                session: Box::new(sess),
            };
        }
        if fp.epoch == marker.epoch && drift_candidate.is_none() {
            // Same-epoch без fingerprint-match'а = drift-сигнал. Keep
            // первого кандидата (DESC порядок → самый свежий save).
            drift_candidate = Some((cred_pk, fp.epoch));
        }
    }
    if let Some((pk, own_epoch)) = drift_candidate {
        RestoreOutcome::DriftDetected {
            peer_credential_pk: pk,
            peer_epoch: marker.epoch,
            own_epoch,
        }
    } else {
        RestoreOutcome::NoMatch
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_ratchet::{Identity, Session as RatchetSession};

    fn pair_synced_sessions() -> (RatchetSession, RatchetSession) {
        // Создать живую 1:1 MLS-сессию (Alice+Bob через Welcome).
        let alice = Identity::new(b"alice").unwrap();
        let bob = Identity::new(b"bob").unwrap();
        let bob_kp = bob.keypackage().unwrap();
        let mut alice_session = RatchetSession::create_group(alice).unwrap();
        let artifacts = alice_session.add_member(&bob_kp).unwrap();
        let bob_session = RatchetSession::join_from_welcome(bob, &artifacts.welcome).unwrap();
        // Sanity: state_fingerprint у обеих сторон идентичен на одинаковом epoch'е.
        assert_eq!(
            alice_session.state_fingerprint(),
            bob_session.state_fingerprint()
        );
        (alice_session, bob_session)
    }

    #[test]
    fn match_returns_session_for_synced_peer() {
        let (alice_session, bob_session) = pair_synced_sessions();
        let bob_fp = bob_session.state_fingerprint();
        let alice_blob = alice_session.snapshot().unwrap();

        let mut store = Store::open_in_memory().unwrap();
        let peer_cred = b"bob-credpk-aaa";
        store.mls_state_save(peer_cred, &alice_blob).unwrap();

        let marker = RestoreMarker {
            epoch: bob_fp.epoch,
            fingerprint: bob_fp.fingerprint,
        };
        match resolve_restore_marker(&marker, &store) {
            RestoreOutcome::Match {
                peer_credential_pk,
                session,
            } => {
                assert_eq!(peer_credential_pk, peer_cred);
                assert_eq!(
                    session.state_fingerprint(),
                    alice_session.state_fingerprint()
                );
            }
            other => panic!("expected Match, got {:?}", other),
        }
    }

    #[test]
    fn drift_detected_when_epoch_matches_but_fingerprint_diverges() {
        let (alice_session, _bob_session) = pair_synced_sessions();
        let blob = alice_session.snapshot().unwrap();
        let mut store = Store::open_in_memory().unwrap();
        store.mls_state_save(b"peer-pk", &blob).unwrap();

        let true_fp = alice_session.state_fingerprint();
        // Same epoch, поломанный fingerprint = drift-сигнал.
        let mut bad = [0u8; 16];
        bad.copy_from_slice(&true_fp.fingerprint);
        bad[0] ^= 0xFF;
        let marker = RestoreMarker {
            epoch: true_fp.epoch,
            fingerprint: bad,
        };
        match resolve_restore_marker(&marker, &store) {
            RestoreOutcome::DriftDetected {
                peer_credential_pk,
                peer_epoch,
                own_epoch,
            } => {
                assert_eq!(peer_credential_pk, b"peer-pk");
                assert_eq!(peer_epoch, true_fp.epoch);
                assert_eq!(own_epoch, true_fp.epoch);
            }
            other => panic!("expected DriftDetected, got {:?}", other),
        }
    }

    #[test]
    fn no_match_when_store_empty() {
        let store = Store::open_in_memory().unwrap();
        let marker = RestoreMarker {
            epoch: 1,
            fingerprint: [0xAA; 16],
        };
        assert!(matches!(
            resolve_restore_marker(&marker, &store),
            RestoreOutcome::NoMatch
        ));
    }

    #[test]
    fn no_match_when_epochs_differ() {
        // Persisted session есть, но peer прислал маркер с эпохой, которой
        // у нас нет → silent NoMatch (initiator fallback'нётся timeout'ом).
        let (alice_session, _bob_session) = pair_synced_sessions();
        let blob = alice_session.snapshot().unwrap();
        let mut store = Store::open_in_memory().unwrap();
        store.mls_state_save(b"peer-pk", &blob).unwrap();
        let true_fp = alice_session.state_fingerprint();
        let marker = RestoreMarker {
            epoch: true_fp.epoch + 99,
            fingerprint: true_fp.fingerprint,
        };
        assert!(matches!(
            resolve_restore_marker(&marker, &store),
            RestoreOutcome::NoMatch
        ));
    }

    #[test]
    fn locked_store_is_silent_no_match() {
        // Fail-closed: locked store → NoMatch, не паника, не leak состояния.
        let (alice_session, _bob_session) = pair_synced_sessions();
        let blob = alice_session.snapshot().unwrap();
        let tmp = {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "min-link-restore-locked-{}-{}.db",
                std::process::id(),
                rand::random::<u64>()
            ));
            p
        };
        let dek = [0x77u8; 32];
        let mut store = Store::open(&tmp, Some(dek)).unwrap();
        store.mls_state_save(b"peer-pk", &blob).unwrap();
        store.lock();
        let fp = alice_session.state_fingerprint();
        let marker = RestoreMarker {
            epoch: fp.epoch,
            fingerprint: fp.fingerprint,
        };
        assert!(matches!(
            resolve_restore_marker(&marker, &store),
            RestoreOutcome::NoMatch
        ));
        let _ = std::fs::remove_file(&tmp);
    }
}
