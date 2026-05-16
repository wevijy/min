//! Propagation node ingestion (Шаг 4.5 Phase 2a).
//!
//! Pure-логика приёма пачки LXMF от клиента в propagation-очередь. Wiring в
//! `node_loop` (Link-data путь под node-mode) + `NodeCommand::Propagation*` —
//! Phase 2b. Reusable harness `node_loop_stress.rs` (DEBT-4) покроет
//! propagation-cmd-during-resolve в Phase 2b.
//!
//! MVP-scope (Explore-выверен, SEC-2 решено): accept-all — stamp НЕ валидируется
//! (`stamp_value = None`), enforcement = follow-up по `enforce_stamps`-флагу.
//! Дедуп по `transient_id` (`min_lxmf::transient_id` = full SHA-256).

use min_store::Store;

/// Сохранить пачку сырых LXMF wire-сообщений в propagation-очередь.
/// Неразбираемые сообщения пропускаются (warn). Дубликаты (по `transient_id`)
/// игнорируются. Возвращает число НОВЫХ сохранённых строк.
pub fn ingest_propagation_batch(
    store: &Store,
    messages: &[Vec<u8>],
    now_ms: i64,
) -> usize {
    let mut stored = 0usize;
    for raw in messages {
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

    fn dest_hash(recipient: &PrivateIdentity) -> [u8; 16] {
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
            ingest_propagation_batch(&store, std::slice::from_ref(&m1), 1000),
            1
        );
        assert_eq!(
            ingest_propagation_batch(&store, std::slice::from_ref(&m2), 1001),
            1
        );
        assert_eq!(ingest_propagation_batch(&store, &[m3], 1002), 1);
        // Повторный ingest — дедуп по transient_id, ноль новых.
        let dup = ingest_propagation_batch(&store, &[m1.clone(), m2.clone()], 2000);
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

        let n = ingest_propagation_batch(&store, &[garbage, good.clone()], 500);
        assert_eq!(n, 1);
        assert_eq!(
            store.propagation_list_for_dest(&dest_hash(&bob)).unwrap().len(),
            1
        );
    }
}
