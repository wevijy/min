//! A-S1-persist-startup-wiring S3a: pure-functional decision-layer для
//! responder-стороны restore-LR. Безопасная политика wire-молчания при
//! отсутствии match'а (по решению/advisor 2026-05-28).
//!
//! ## Контракт
//!
//! Initiator кладёт [`RestoreMarker`] (epoch + fingerprint) в LR. Responder
//! принимает решение через [`resolve_restore_marker`]:
//! - **Match** — `(epoch, fingerprint)` совпал с индексом одного из persisted
//!   MLS-state'ов responder'а → отвечать LP, resume'ить session без
//!   `BUNDLE_REQUEST`.
//! - **NoMatch** — совпадения нет → silent drop, initiator fallback'нётся на
//!   vanilla-LR по LP-timeout'у (или vanilla peer отвергнет 88/91 payload как
//!   `BadPayloadLen` — тот же путь).
//!
//! Scope v1: только 1:1-сессии из `mls_state`; groups (см. `mls_groups`)
//! изолированы своей таблицей и в lookup'е не участвуют.
//!
//! ## A-S1-RESTORE-SCAN-PREAUTH: почему lookup индексный и почему нет drift'а
//!
//! Маркер — 24 байта в НЕаутентифицированном `LinkRequest`: его пришлёт любой
//! сосед по интерфейсу, ничего не доказав. Отсюда два ограничения.
//!
//! **Работа до аутентификации ограничена одним индексным SELECT'ом.** Прежняя
//! версия перебирала ВСЕ строки `mls_state` с полным `unseal` +
//! `Session::from_snapshot` на каждой. Замер (on-disk + Tier-2 DEK, N=256):
//! 742 мс, ровно 256 unseal + 256 decode на один такой пакет — а вызов стоит
//! синхронно в арме `select!` узла. Теперь blob расшифровывается ТОЛЬКО при
//! попадании в индекс, а попадание требует знания 16-байтного fingerprint'а
//! (производная `epoch_authenticator` — общего секрета группы).
//!
//! **`DriftDetected` убран, потому что его нечем связать с личностью пира.**
//! Он выдавался при совпадении ОДНОГО `epoch` — а epoch это маленькое целое
//! (после первого `add_member` он равен 1), его подбирают перебором. Хуже
//! того, в `LinkRequest` вообще нет долговременной идентичности инициатора:
//! `link_initiator.rs` кладёт туда свежий `PrivateIdentity::generate()` и в
//! x25519-, и в ed25519-поле. Привязать сигнал к пиру нечем в принципе:
//! единственный секрет в маркере — fingerprint, а он при настоящем drift'е по
//! определению НЕ совпадает. Поэтому по неаутентифицированному LR нельзя
//! отличить «пир разъехался» от «сосед угадал epoch», и `SessionDesyncDetected`
//! (диалог в UI, ведущий к `ResetRatchet`, который сносит ИСПРАВНУЮ сессию)
//! из этого пути не эмитится. Настоящий drift виден на аутентифицированном
//! пути, и он теперь подключён: провал расшифровки на Established-сессии,
//! `A-S1-DRIFT-AUTHENTICATED-PATH` в `ratchet_session::dispatch_app`.

use min_packet::link::RestoreMarker;
use min_ratchet::Session;
use min_store::Store;

/// Decision-результат [`resolve_restore_marker`]. Caller (node_loop / S3b)
/// решает что делать с `Session` (`Match`).
pub enum RestoreOutcome {
    /// Persisted session совпала по `(epoch, fingerprint)` — и совпадение
    /// перепроверено по расшифрованному snapshot'у, не только по индексу.
    /// Caller resume'ит session без `BUNDLE_REQUEST`. `peer_credential_pk`
    /// = ключ в `mls_state` (= identifier пира в Min: dest_hash либо
    /// long-term Ed25519 pubkey hash — какой использовался при save).
    ///
    /// `Session` обёрнута в `Box` — её размер ~1.6 KB, иначе enum раздуется
    /// и каждый эмитимый `RestoreOutcome::NoMatch` стоит heap-объёма.
    Match {
        peer_credential_pk: Vec<u8>,
        session: Box<Session>,
    },
    /// Совпадения нет → silent drop, initiator fallback'ится на vanilla-LR по
    /// timeout'у. Сюда же попадает `Store::Locked` / битый snapshot / строка
    /// без индекса (записана до схемы v24) — fail-closed.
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
            RestoreOutcome::NoMatch => f.write_str("NoMatch"),
        }
    }
}

/// Сколько работы стоил один вызов [`resolve_restore_marker`]. Прибор, а не
/// метрика для красоты: именно эти числа отделяют «lookup по индексу» от
/// «перебор с расшифровкой», и именно они регрессируют молча. Раскладывается
/// без остатка — каждая расшифровка попадает ровно в один счётчик.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ScanCost {
    /// Сколько строк `mls_state` вообще рассмотрено. Индексный lookup даёт
    /// 0 (промах) либо 1 (попадание) независимо от размера таблицы.
    pub rows_examined: usize,
    /// Сколько sealed-blob'ов расшифровано (`unseal` под Tier-2 DEK).
    pub blobs_unsealed: usize,
    /// Сколько `Session::from_snapshot` (= `Identity::restore_state` +
    /// `MlsGroup::load`) выполнено — самая дорогая операция из трёх.
    pub sessions_decoded: usize,
}

/// Найти persisted session под restore-маркер: ОДИН SELECT по
/// `idx_mls_state_marker`, расшифровка — только при попадании.
///
/// Возвращает и стоимость вызова ([`ScanCost`]): вызов стоит на пути
/// неаутентифицированного пакета, поэтому его цена — часть контракта, а не
/// деталь реализации.
pub fn resolve_restore_marker(marker: &RestoreMarker, store: &Store) -> (RestoreOutcome, ScanCost) {
    let mut cost = ScanCost::default();
    let cred_pk = match store.mls_state_find_by_marker(marker.epoch, &marker.fingerprint) {
        Ok(Some(pk)) => pk,
        // Промаха индекса достаточно: дальше работы нет вообще.
        Ok(None) => return (RestoreOutcome::NoMatch, cost),
        // Store::Locked / IO — fail-closed, молча.
        Err(_) => return (RestoreOutcome::NoMatch, cost),
    };
    cost.rows_examined = 1;

    let row = match store.mls_state_load(&cred_pk) {
        Ok(Some(r)) => r,
        _ => return (RestoreOutcome::NoMatch, cost),
    };
    cost.blobs_unsealed = 1;

    let sess = match Session::from_snapshot(&row.blob) {
        Ok(s) => s,
        Err(_) => return (RestoreOutcome::NoMatch, cost),
    };
    cost.sessions_decoded = 1;

    // Индекс — ускоритель, а не доказательство: если он разъехался с blob'ом,
    // «match» вернул бы состояние, которого нет. Сверяем по расшифрованному
    // snapshot'у. Цена проверки платится только на попадании, а попадание
    // требует знания fingerprint'а — подобрать его нельзя.
    let fp = sess.state_fingerprint();
    if fp.epoch != marker.epoch || fp.fingerprint != marker.fingerprint {
        tracing::warn!(
            peer = %hex::encode(&cred_pk),
            index_epoch = marker.epoch,
            actual_epoch = fp.epoch,
            "restore-marker: индекс mls_state разошёлся с blob'ом — NoMatch"
        );
        return (RestoreOutcome::NoMatch, cost);
    }

    (
        RestoreOutcome::Match {
            peer_credential_pk: cred_pk,
            session: Box::new(sess),
        },
        cost,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_ratchet::{Identity, Session as RatchetSession};
    use min_store::mls_state::MlsStateIndex;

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

    /// Как это делает `persist_after_op`: blob и его индекс — одной записью.
    fn save_indexed(store: &mut Store, pk: &[u8], sess: &RatchetSession) {
        let fp = sess.state_fingerprint();
        let blob = sess.snapshot().unwrap();
        store
            .mls_state_save(
                pk,
                &blob,
                Some(MlsStateIndex {
                    epoch: fp.epoch,
                    fingerprint: fp.fingerprint,
                }),
            )
            .unwrap();
    }

    #[test]
    fn match_returns_session_for_synced_peer() {
        let (alice_session, bob_session) = pair_synced_sessions();
        let bob_fp = bob_session.state_fingerprint();

        let mut store = Store::open_in_memory().unwrap();
        let peer_cred = b"bob-credpk-aaa";
        save_indexed(&mut store, peer_cred, &alice_session);

        let marker = RestoreMarker {
            epoch: bob_fp.epoch,
            fingerprint: bob_fp.fingerprint,
        };
        let (outcome, cost) = resolve_restore_marker(&marker, &store);
        match outcome {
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
        // Попадание стоит ровно одну строку / один unseal / один decode.
        assert_eq!(
            cost,
            ScanCost {
                rows_examined: 1,
                blobs_unsealed: 1,
                sessions_decoded: 1,
            }
        );
    }

    #[test]
    fn no_match_when_store_empty() {
        let store = Store::open_in_memory().unwrap();
        let marker = RestoreMarker {
            epoch: 1,
            fingerprint: [0xAA; 16],
        };
        let (outcome, cost) = resolve_restore_marker(&marker, &store);
        assert!(matches!(outcome, RestoreOutcome::NoMatch));
        assert_eq!(cost, ScanCost::default());
    }

    #[test]
    fn no_match_when_epochs_differ() {
        // Persisted session есть, но peer прислал маркер с эпохой, которой
        // у нас нет → silent NoMatch (initiator fallback'нётся timeout'ом).
        let (alice_session, _bob_session) = pair_synced_sessions();
        let mut store = Store::open_in_memory().unwrap();
        save_indexed(&mut store, b"peer-pk", &alice_session);
        let true_fp = alice_session.state_fingerprint();
        let marker = RestoreMarker {
            epoch: true_fp.epoch + 99,
            fingerprint: true_fp.fingerprint,
        };
        let (outcome, _) = resolve_restore_marker(&marker, &store);
        assert!(matches!(outcome, RestoreOutcome::NoMatch));
    }

    #[test]
    fn locked_store_is_silent_no_match() {
        // Fail-closed: locked store → NoMatch, не паника, не leak состояния.
        let (alice_session, _bob_session) = pair_synced_sessions();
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
        save_indexed(&mut store, b"peer-pk", &alice_session);
        store.lock();
        let fp = alice_session.state_fingerprint();
        let marker = RestoreMarker {
            epoch: fp.epoch,
            fingerprint: fp.fingerprint,
        };
        let (outcome, cost) = resolve_restore_marker(&marker, &store);
        assert!(matches!(outcome, RestoreOutcome::NoMatch));
        assert_eq!(cost, ScanCost::default(), "locked store не стоит ни строки");
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn row_persisted_before_schema_v24_never_matches() {
        // Строка без индекса (апгрейд с v23) — fail-closed, не «на всякий
        // случай перебором». Инициатор откатится на vanilla-LR.
        let (alice_session, _bob) = pair_synced_sessions();
        let blob = alice_session.snapshot().unwrap();
        let mut store = Store::open_in_memory().unwrap();
        store.mls_state_save(b"peer-pk", &blob, None).unwrap();
        let fp = alice_session.state_fingerprint();
        let marker = RestoreMarker {
            epoch: fp.epoch,
            fingerprint: fp.fingerprint,
        };
        let (outcome, cost) = resolve_restore_marker(&marker, &store);
        assert!(matches!(outcome, RestoreOutcome::NoMatch));
        assert_eq!(cost, ScanCost::default());
    }

    #[test]
    fn stale_index_does_not_authorise_a_match() {
        // Индекс — ускоритель, не доказательство. Если он указывает на
        // состояние, которого в blob'е нет, match выдавать нельзя.
        let (alice_session, _bob) = pair_synced_sessions();
        let blob = alice_session.snapshot().unwrap();
        let mut store = Store::open_in_memory().unwrap();
        let bogus = MlsStateIndex {
            epoch: 4242,
            fingerprint: [0x5A; 16],
        };
        store
            .mls_state_save(b"peer-pk", &blob, Some(bogus))
            .unwrap();
        let marker = RestoreMarker {
            epoch: bogus.epoch,
            fingerprint: bogus.fingerprint,
        };
        let (outcome, cost) = resolve_restore_marker(&marker, &store);
        assert!(
            matches!(outcome, RestoreOutcome::NoMatch),
            "совпадение по индексу без совпадения по blob'у — не match"
        );
        assert_eq!(cost.sessions_decoded, 1, "проверка стоила один decode");
    }

    // ---- A-S1-RESTORE-SCAN-PREAUTH: регрессия на сам дефект ----

    /// Раньше это был перебор всей таблицы с `unseal` + `Session::from_snapshot`
    /// на каждой строке — 24 байта от неаутентифицированного соседа стоили
    /// узлу O(N) расшифровок синхронно в арме `select!`. Замер до правки:
    /// N=256 → 256 unseal + 256 decode, 742 мс.
    #[test]
    fn garbage_marker_costs_nothing_regardless_of_table_size() {
        let (alice_session, _bob) = pair_synced_sessions();
        for n in [1usize, 16, 256] {
            let mut store = Store::open_in_memory().unwrap();
            for i in 0..n {
                let mut pk = vec![0u8; 24];
                pk[0..8].copy_from_slice(&(i as u64).to_be_bytes());
                save_indexed(&mut store, &pk, &alice_session);
            }
            let marker = RestoreMarker {
                epoch: alice_session.state_fingerprint().epoch + 99,
                fingerprint: [0xAB; 16],
            };
            let (outcome, cost) = resolve_restore_marker(&marker, &store);
            assert!(matches!(outcome, RestoreOutcome::NoMatch));
            assert_eq!(
                cost,
                ScanCost::default(),
                "N={n}: мусорный маркер не должен стоить ни одной расшифровки"
            );
        }
    }

    /// Вторая половина того же корня: `DriftDetected` выдавался по совпадению
    /// одного `epoch`. Epoch — маленькое целое (здесь 1), подбирается
    /// перебором, и назывался при этом ПРОИЗВОЛЬНЫЙ пир — LR не несёт никакой
    /// долговременной идентичности инициатора. Пользователь получал диалог
    /// «сессия разъехалась» и `ResetRatchet` сносил исправную сессию.
    #[test]
    fn guessing_the_epoch_no_longer_names_an_unrelated_peer() {
        let (alice_session, _bob) = pair_synced_sessions();
        let mut store = Store::open_in_memory().unwrap();
        save_indexed(&mut store, b"innocent-peer", &alice_session);
        let real_epoch = alice_session.state_fingerprint().epoch;
        assert!(real_epoch < 16, "epoch тривиально перебираем: {real_epoch}");

        for epoch in 0..16u64 {
            for fp_byte in [0x00u8, 0xFF, 0xAB] {
                let marker = RestoreMarker {
                    epoch,
                    fingerprint: [fp_byte; 16],
                };
                let (outcome, cost) = resolve_restore_marker(&marker, &store);
                assert!(
                    matches!(outcome, RestoreOutcome::NoMatch),
                    "epoch={epoch} fp={fp_byte:#04x}: подобранный epoch не должен \
                     называть пира"
                );
                assert_eq!(cost, ScanCost::default());
            }
        }
    }
}
