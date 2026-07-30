//! Propagation node ingestion (Шаг 4.5 Phase 2a).
//!
//! Pure-логика приёма пачки LXMF от клиента в propagation-очередь. Wiring в
//! `node_loop` (Link-data путь под node-mode) + `NodeCommand::Propagation*` —
//! Phase 2b. Reusable harness `node_loop_stress.rs` (DEBT-4) покроет
//! propagation-cmd-during-resolve в Phase 2b.
//!
//! **Stamp-PoW (SEC-2) на этом пути НЕ проверяется — и не может (PKT-F10).**
//! Живой прод-вход ровно один: [`ingest_propagation_envelope`], а конверт для
//! ноды непрозрачен. `validate_pn_stamp` считает работу над plaintext'ом LXMF,
//! которого у ноды нет по построению (privacy-инвариант SEC-3). Конфиг-флаг
//! `propagation.enforce_stamps` до 2026-07-30 молча игнорировался на всём
//! пути; теперь `true` валит загрузку конфига (`config::deny_enforce_stamps`),
//! чтобы «включено» не значило «не проверяется ничего».
//! Механизм-преемник — PoW над байтами КОНВЕРТА (`PKT-F10b`, wire-решение).
//! Дедуп по `transient_id` (`min_lxmf::transient_id` = full SHA-256).

// Используется только в тестах этого файла (несколько test-модулей).
#[cfg(test)]
use min_identity::ADDRESS_LEN;
use min_store::Store;

/// C-S2 SEC-3: сохранить SEC-3 propagation envelope в очередь opaque
/// (без decrypt'а). `tid` детерминирован = первые 16B SHA-256(envelope) →
/// дубликаты (captured-replay) дедупятся на propagation-уровне.
/// Возвращает `true` при insert, `false` при дубле.
///
/// Stamp-валидация **не делается**: нода не видит plaintext — это и есть
/// SEC-3, а не пробел. Прежняя формулировка обещала «defer to recipient-side
/// enforce_stamps» — обещание было ложным, на recipient-стороне проверки
/// штампа нет вообще, и появиться ей неоткуда: штампы никто не ставит
/// (генератора нет — `PKT-F11`), так что гейт у получателя сегодня отверг бы
/// ВСЕ сообщения. Здесь принимается всё; цена записана в `PKT-F10b`.
pub fn ingest_propagation_envelope(store: &Store, envelope_bytes: &[u8], now_ms: i64) -> bool {
    use min_crypto::propagation::parse_envelope_outer;
    use sha2::{Digest, Sha256};

    let outer = match parse_envelope_outer(envelope_bytes) {
        Ok(o) => o,
        Err(e) => {
            tracing::warn!(error = ?e, "propagation envelope parse_outer failed");
            return false;
        }
    };
    let hash = Sha256::digest(envelope_bytes);
    let mut tid = [0u8; 16];
    tid.copy_from_slice(&hash[..16]);
    match store.propagation_store(&tid, &outer.dest_hash, envelope_bytes, now_ms, None) {
        Ok(stored) => stored,
        Err(e) => {
            tracing::warn!(error = %e, "propagation_store (envelope) failed");
            false
        }
    }
}

/// Сохранить пачку сырых LXMF wire-сообщений в propagation-очередь.
/// Неразбираемые сообщения пропускаются (warn). При `enforce_stamps`
/// сообщения с невалидным stamp-PoW отбрасываются (SEC-2). Дубликаты
/// (по `transient_id`) игнорируются. Возвращает число НОВЫХ сохранённых.
///
/// ⚠️ **Production-вызовов НЕТ** (проверено grep'ом по всему workspace,
/// 2026-07-30): единственные caller'ы — `#[cfg(test)]` этого же файла.
/// Прод-путь plain-батча удалён под CC-1 (`handlers.rs`: «legacy propagation
/// batch (без envelope) — drop»), а живой конверт сюда не попадает. Функция
/// оставлена как единственный consumer byte-exact порта `crate::stamp`
/// (cross-tested против golden из настоящего python-LXMF) — удалять её
/// вместе с этим покрытием не за что, но **строить на ней планы нельзя**:
/// посылка `plans/meta-spam-defense-design.md` §M1 («главный готовый рычаг»)
/// именно поэтому ложна (`PKT-F10`).
pub fn ingest_propagation_batch(
    store: &Store,
    messages: &[Vec<u8>],
    now_ms: i64,
    enforce_stamps: bool,
) -> usize {
    // SEC: cap на размер батча — иначе клиент мог скормить propagation-ноде
    // батч из сотен тысяч сообщений (parse+insert каждого = CPU/IO DoS).
    const MAX_BATCH_INGEST: usize = 512;
    if messages.len() > MAX_BATCH_INGEST {
        tracing::warn!(
            total = messages.len(),
            cap = MAX_BATCH_INGEST,
            "propagation ingest: batch обрезан (flood guard)"
        );
    }
    let messages = &messages[..messages.len().min(MAX_BATCH_INGEST)];
    let mut stored = 0usize;
    for raw in messages {
        if enforce_stamps && !crate::stamp::validate_pn_stamp(raw, crate::stamp::MIN_ACCEPTED_COST)
        {
            tracing::warn!("propagation ingest: invalid LXMF stamp-PoW — drop (SEC-2 enforce)");
            continue;
        }
        let parsed = match min_lxmf::parse(raw) {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(error = %e, "propagation ingest: unparseable LXMF — skip");
                continue;
            }
        };
        let tid = min_lxmf::transient_id(raw);
        match store.propagation_store(&tid, &parsed.destination_hash, raw, now_ms, None) {
            Ok(true) => stored += 1,
            Ok(false) => {} // дубликат — идемпотентно
            Err(e) => {
                tracing::warn!(error = %e, "propagation_store failed");
            }
        }
    }
    stored
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::{Destination, PrivateIdentity};
    use min_store::Store;

    fn dest_hash(recipient: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
        Destination::single_input(&recipient.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash
    }

    #[test]
    fn ingest_stores_dedups_and_groups_by_dest() {
        let store = Store::open_in_memory().unwrap();
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let carol = PrivateIdentity::generate();
        let bob_d = dest_hash(&bob);
        let carol_d = dest_hash(&carol);

        let m1 = min_lxmf::build(&alice, bob_d, 1.0, b"to-bob-1");
        let m2 = min_lxmf::build(&alice, bob_d, 2.0, b"to-bob-2");
        let m3 = min_lxmf::build(&alice, carol_d, 3.0, b"to-carol");

        // Различные received_at_ms → детерминированный FIFO (вторичная
        // сортировка по transient_id срабатывала бы только при равном
        // received_at_ms — hash-порядок, не insertion).
        assert_eq!(
            ingest_propagation_batch(&store, std::slice::from_ref(&m1), 1000, false),
            1
        );
        assert_eq!(
            ingest_propagation_batch(&store, std::slice::from_ref(&m2), 1001, false),
            1
        );
        assert_eq!(ingest_propagation_batch(&store, &[m3], 1002, false), 1);
        // Повторный ingest — дедуп по transient_id, ноль новых.
        let dup = ingest_propagation_batch(&store, &[m1.clone(), m2.clone()], 2000, false);
        assert_eq!(dup, 0);

        // Группировка по получателю + FIFO по времени приёма.
        let bob_q = store.propagation_list_for_dest(&bob_d).unwrap();
        assert_eq!(bob_q.len(), 2);
        assert_eq!(bob_q[0].payload, m1); // received_at_ms 1000 < 1001
        assert_eq!(bob_q[1].payload, m2);
        assert!(bob_q[0].stamp_value.is_none()); // SEC-2 accept-all
        assert_eq!(store.propagation_list_for_dest(&carol_d).unwrap().len(), 1);
    }

    #[test]
    fn ingest_skips_unparseable_keeps_valid() {
        let store = Store::open_in_memory().unwrap();
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let good = min_lxmf::build(&alice, dest_hash(&bob), 1.0, b"ok");
        let garbage = vec![0u8; 8]; // короче LXMF-заголовка → parse Err

        let n = ingest_propagation_batch(&store, &[garbage, good.clone()], 500, false);
        assert_eq!(n, 1);
        assert_eq!(
            store
                .propagation_list_for_dest(&dest_hash(&bob))
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn enforce_stamps_drops_unstamped_messages() {
        // SEC-2: при enforce_stamps обычное LXMF-сообщение БЕЗ валидного
        // PoW-stamp'а отбрасывается (последние 32B трактуются как stamp,
        // PoW почти наверняка не сошёлся). accept-all (false) — хранит.
        let store = Store::open_in_memory().unwrap();
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_d = dest_hash(&bob);
        let unstamped = min_lxmf::build(&alice, bob_d, 1.0, b"no-stamp-here");

        assert_eq!(
            ingest_propagation_batch(&store, std::slice::from_ref(&unstamped), 100, true),
            0,
            "enforce=true должен отбросить сообщение без валидного stamp"
        );
        assert!(store.propagation_list_for_dest(&bob_d).unwrap().is_empty());

        assert_eq!(
            ingest_propagation_batch(&store, &[unstamped], 101, false),
            1,
            "enforce=false (accept-all) хранит как раньше"
        );
        assert_eq!(store.propagation_list_for_dest(&bob_d).unwrap().len(), 1);
    }
}
