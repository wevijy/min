//! Propagation node ingestion (Шаг 4.5 Phase 2a).
//!
//! Pure-логика приёма пачки LXMF от клиента в propagation-очередь. Wiring в
//! `node_loop` (Link-data путь под node-mode) + `NodeCommand::Propagation*` —
//! Phase 2b. Reusable harness `node_loop_stress.rs` (DEBT-4) покроет
//! propagation-cmd-during-resolve в Phase 2b.
//!
//! **Анти-спам (`PKT-F10b`) стоит здесь и работает по байтам конверта.**
//! Живой прод-вход ровно один: [`ingest_propagation_envelope`], и конверт для
//! ноды непрозрачен. LXMF-штамп (`validate_pn_stamp`) считается над plaintext'ом,
//! которого у ноды нет по построению (SEC-3), — поэтому проверяется НЕ он, а
//! envelope-штамп: PoW над `SHA-256(конверт без хвостовых 32 байт)`. Нода
//! считает его, ничего не расшифровывая; privacy-инвариант цел.
//!
//! Что защищает и что нет, честно: штамп бережёт **хранилище ноды**, а не
//! эфир — флуд занимает радио до всякой проверки. Эфир не защищает ничто из
//! здешнего; хранилище защищают ДВА рычага, и оба нужны:
//! потолки очереди (вытеснение, [`min_store::Store::propagation_evict_to_fit`])
//! и стоимость входа для незнакомца.
//!
//! Дедуп по первым 16 байтам `SHA-256(envelope)`.

// Используется только в тестах этого файла (несколько test-модулей).
#[cfg(test)]
use min_identity::ADDRESS_LEN;
use min_store::Store;

/// Политика приёма на propagation-ноде (`PKT-F10b`). Собирается из
/// `config.propagation` + того, что известно про КОНКРЕТНОГО загружающего.
#[derive(Debug, Clone, Copy)]
pub struct IngestPolicy {
    /// Требовать оплаченный конверт со всех, кроме впущенных оператором.
    pub enforce_stamps: bool,
    /// Стоимость PoW в битах (`config.propagation.stamp_cost`).
    pub stamp_cost: u32,
    /// Загружающий назвался по `LINKIDENTIFY` И стоит в
    /// `allow_unstamped_from` ⇒ работу с него не требуем. Считает вызывающий:
    /// у этого модуля нет ни Link'а, ни реестра сессий.
    pub uploader_allowed_unstamped: bool,
    /// Потолок очереди в байтах; `0` = выключен.
    pub max_queue_bytes: i64,
    /// Потолок на одного получателя; `0` = выключен.
    pub max_queue_bytes_per_dest: i64,
}

impl IngestPolicy {
    /// Политика для пути, где загружающий заведомо неизвестен (одиночный
    /// пакет: Link'а нет ⇒ и `LINKIDENTIFY` быть не могло).
    pub fn anonymous(cfg: &crate::config::PropagationConfig) -> Self {
        Self {
            enforce_stamps: cfg.enforce_stamps,
            stamp_cost: cfg.stamp_cost,
            uploader_allowed_unstamped: false,
            max_queue_bytes: cfg.max_queue_bytes,
            max_queue_bytes_per_dest: cfg.max_queue_bytes_per_dest,
        }
    }

    /// Та же политика, но загружающий доказал ключ и впущен оператором.
    pub fn with_allowed_uploader(mut self, allowed: bool) -> Self {
        self.uploader_allowed_unstamped = allowed;
        self
    }
}

/// Конфиг ноды + разобранный allow-список в одном месте: чтобы «кто впущен»
/// решалось ОДНОЙ функцией, а не тремя похожими на трёх путях приёма.
#[derive(Debug, Clone)]
pub struct PropagationGate {
    base: IngestPolicy,
    allow_unstamped: Vec<[u8; min_identity::ADDRESS_LEN]>,
}

impl PropagationGate {
    pub fn from_config(cfg: &crate::config::PropagationConfig) -> Self {
        Self {
            base: IngestPolicy::anonymous(cfg),
            allow_unstamped: cfg.allow_unstamped_hashes(),
        }
    }

    /// Путь без Link'а: загружающий неизвестен, значит платит.
    pub fn anonymous(&self) -> IngestPolicy {
        self.base
    }

    /// Загружающий доказал ключ по `LINKIDENTIFY` (`LinkSession::
    /// verified_identity`, 64 байта `X25519_pub ‖ Ed25519_pub`).
    ///
    /// Сверяем хеш ЯДРА ключей, а не адрес: ML-DSA-ключа в `LINKIDENTIFY` нет,
    /// и адрес PQ-привязанной identity из этих 64 байт не выводится
    /// (`PublicIdentity::hash` считает его с ML-DSA). Хеш ядра однозначен
    /// ровно настолько, насколько однозначно доказанное — сам ключ.
    pub fn for_uploader(&self, verified_identity: Option<[u8; 64]>) -> IngestPolicy {
        let allowed = verified_identity
            .and_then(|pk| min_identity::PublicIdentity::from_bytes(&pk).ok())
            .is_some_and(|id| self.allow_unstamped.contains(&id.hash()));
        self.base.with_allowed_uploader(allowed)
    }
}

/// C-S2 SEC-3: сохранить propagation envelope в очередь opaque (без decrypt'а).
/// `tid` детерминирован = первые 16B SHA-256(envelope) → дубликаты
/// (captured-replay) дедупятся на propagation-уровне.
/// Возвращает `true` при insert, `false` при отказе или дубле.
///
/// Порядок проверок — от дешёвых к дорогим: разбор заголовка (микросекунды) →
/// оплата (один workblock, единицы мс) → запись. Обратный порядок дал бы
/// бесплатный CPU-DoS: заставить ноду считать PoW-проверку мусора.
pub fn ingest_propagation_envelope(
    store: &Store,
    envelope_bytes: &[u8],
    now_ms: i64,
    policy: IngestPolicy,
) -> bool {
    use min_crypto::propagation::parse_envelope_outer;
    use sha2::{Digest, Sha256};

    let outer = match parse_envelope_outer(envelope_bytes) {
        Ok(o) => o,
        Err(e) => {
            tracing::warn!(error = ?e, "propagation envelope parse_outer failed");
            return false;
        }
    };

    // Оплата требуется, только если оператор не впустил этого загружающего.
    let must_pay = policy.enforce_stamps && !policy.uploader_allowed_unstamped;
    if must_pay && !crate::stamp::validate_envelope_stamp(envelope_bytes, policy.stamp_cost) {
        tracing::warn!(
            version = outer.version,
            stamped = outer.stamp.is_some(),
            cost = policy.stamp_cost,
            "propagation ingest: конверт без валидного envelope-штампа — drop (PKT-F10b)"
        );
        return false;
    }

    let hash = Sha256::digest(envelope_bytes);
    let mut tid = [0u8; 16];
    tid.copy_from_slice(&hash[..16]);
    let stored = match store.propagation_store(&tid, &outer.dest_hash, envelope_bytes, now_ms, None)
    {
        Ok(stored) => stored,
        Err(e) => {
            tracing::warn!(error = %e, "propagation_store (envelope) failed");
            return false;
        }
    };

    // Потолки применяются ПОСЛЕ вставки (порт `clean_message_store`): решение
    // «кто лишний» принимается по весу над всей очередью, включая новичка, —
    // иначе свежий флуд всегда выигрывал бы у старых честных строк.
    if stored {
        match store.propagation_evict_to_fit(
            now_ms,
            policy.max_queue_bytes,
            policy.max_queue_bytes_per_dest,
        ) {
            Ok(n) if n > 0 => {
                tracing::info!(evicted = n, "propagation queue: вытеснено по потолку")
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "propagation_evict_to_fit failed"),
        }
    }
    stored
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

/// `PKT-F10b`: политика приёма конверта на propagation-ноде.
///
/// Конверты здесь настоящие (`min_ratchet::offline_envelope`), а не заготовки:
/// проверяется путь целиком — от версии на wire до записи в очередь.
#[cfg(test)]
mod ingest_policy_tests {
    use super::*;
    use crate::config::PropagationConfig;
    use min_identity::{Destination, PrivateIdentity};
    use min_store::Store;

    /// Дешёвая стоимость: тест обязан считаться миллисекунды. Продуктовая 13
    /// мерится отдельно — это не место для замера цены.
    const COST: u32 = 4;

    fn recipient() -> (PrivateIdentity, [u8; ADDRESS_LEN], [u8; 1568]) {
        let bob = PrivateIdentity::generate();
        let dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let (_dk, ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
        (bob, dest, ek)
    }

    /// Неоплаченный конверт `ver=3` — ровно то, что шлёт клиент с
    /// `upload_auth = "identify"`.
    fn unstamped_envelope(bob: &PrivateIdentity, dest: [u8; ADDRESS_LEN], body: &[u8]) -> Vec<u8> {
        let (_dk, ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
        min_ratchet::offline_envelope::seal_offline_envelope(
            &dest,
            &bob.public().encryption_pub_bytes(),
            &ek,
            body,
        )
        .expect("seal ver=3")
    }

    /// Оплаченный конверт `ver=4`: тело + работа по его финальным байтам —
    /// та же последовательность, что в проде (`try_pq_offline_propagation`).
    fn stamped_envelope(
        bob: &PrivateIdentity,
        dest: [u8; ADDRESS_LEN],
        body: &[u8],
        cost: u32,
    ) -> Vec<u8> {
        let (_dk, ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
        let mut envelope = min_ratchet::offline_envelope::seal_offline_envelope_stamped_body(
            &dest,
            &bob.public().encryption_pub_bytes(),
            &ek,
            body,
        )
        .expect("seal ver=4 body");
        let material = crate::stamp::envelope_stamp_material(&envelope);
        envelope.extend_from_slice(&crate::stamp::generate_envelope_stamp(&material, cost));
        envelope
    }

    fn enforcing_config() -> PropagationConfig {
        PropagationConfig {
            enforce_stamps: true,
            stamp_cost: COST,
            ..Default::default()
        }
    }

    #[test]
    fn unstamped_envelope_is_rejected_when_work_is_required() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = unstamped_envelope(&bob, dest, b"free ride");
        let gate = PropagationGate::from_config(&enforcing_config());

        assert!(
            !ingest_propagation_envelope(&store, &envelope, 1000, gate.anonymous()),
            "ver=3 от незнакомца = вход без оплаты"
        );
        assert!(store.propagation_list_for_dest(&dest).unwrap().is_empty());
    }

    #[test]
    fn stamped_envelope_is_accepted_and_stored_byte_identical() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = stamped_envelope(&bob, dest, b"paid up", COST);
        let gate = PropagationGate::from_config(&enforcing_config());

        assert!(ingest_propagation_envelope(
            &store,
            &envelope,
            1000,
            gate.anonymous()
        ));
        let q = store.propagation_list_for_dest(&dest).unwrap();
        assert_eq!(q.len(), 1);
        assert_eq!(
            q[0].payload, envelope,
            "хранится конверт целиком, вместе со штампом: доставлять получателю \
             нужно ровно те байты, которые пришли"
        );
    }

    /// Заплатить меньше запрошенного не считается оплатой — иначе потолок
    /// стоимости у оператора не значил бы ничего.
    #[test]
    fn cheaper_stamp_is_rejected() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = stamped_envelope(&bob, dest, b"underpaid", 1);
        let gate = PropagationGate::from_config(&PropagationConfig {
            enforce_stamps: true,
            stamp_cost: 20,
            ..Default::default()
        });

        assert!(!ingest_propagation_envelope(
            &store,
            &envelope,
            1000,
            gate.anonymous()
        ));
    }

    /// Оператор впустил конкретный ключ ⇒ его `ver=3` принимается. Именно
    /// этим вторая рука `upload_auth` и оплачивается — метаданными, не работой.
    #[test]
    fn allow_listed_uploader_pays_with_its_name() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = unstamped_envelope(&bob, dest, b"known uploader");

        let uploader = PrivateIdentity::generate();
        let pubkey64 = uploader.public_bytes();
        let core_hash = min_identity::PublicIdentity::from_bytes(&pubkey64)
            .unwrap()
            .hash();
        let gate = PropagationGate::from_config(&PropagationConfig {
            allow_unstamped_from: vec![hex::encode(core_hash)],
            ..enforcing_config()
        });

        assert!(
            ingest_propagation_envelope(&store, &envelope, 1000, gate.for_uploader(Some(pubkey64))),
            "впущенный оператором грузит без работы"
        );
        assert_eq!(store.propagation_list_for_dest(&dest).unwrap().len(), 1);
    }

    /// Доказать ключ мало — нужно стоять в списке. Иначе `LINKIDENTIFY` был бы
    /// не пропуском, а способом обойти оплату: назваться может кто угодно.
    #[test]
    fn identified_but_unlisted_uploader_still_pays() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = unstamped_envelope(&bob, dest, b"stranger with a name");

        let stranger = PrivateIdentity::generate();
        let gate = PropagationGate::from_config(&enforcing_config());

        assert!(!ingest_propagation_envelope(
            &store,
            &envelope,
            1000,
            gate.for_uploader(Some(stranger.public_bytes()))
        ));
    }

    /// `enforce_stamps = false` — нода без анти-спама. Валидная конфигурация
    /// (и ровно то, что было до `PKT-F10b`), поэтому проверяется явно.
    #[test]
    fn disabled_enforcement_accepts_unstamped() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        let envelope = unstamped_envelope(&bob, dest, b"open node");
        let gate = PropagationGate::from_config(&PropagationConfig {
            enforce_stamps: false,
            ..Default::default()
        });

        assert!(ingest_propagation_envelope(
            &store,
            &envelope,
            1000,
            gate.anonymous()
        ));
    }

    /// Потолок применяется на самом ingest'е, а не только по таймеру: иначе
    /// между уборками очередь растёт без границ — а флудеру нужен ровно этот
    /// промежуток.
    #[test]
    fn per_dest_cap_is_applied_at_ingest() {
        let store = Store::open_in_memory().unwrap();
        let (bob, dest, _ek) = recipient();
        // Конверт ≈1.7 КБ (ML-KEM ct) ⇒ потолок в 4 КБ держит две штуки.
        let gate = PropagationGate::from_config(&PropagationConfig {
            enforce_stamps: false,
            max_queue_bytes_per_dest: 4096,
            ..Default::default()
        });

        for i in 0..5u8 {
            let envelope = unstamped_envelope(&bob, dest, &[b'a' + i; 32]);
            ingest_propagation_envelope(&store, &envelope, 1000 + i as i64, gate.anonymous());
        }

        let total: i64 = store
            .propagation_list_for_dest(&dest)
            .unwrap()
            .iter()
            .map(|e| e.payload.len() as i64)
            .sum();
        assert!(
            total <= 4096,
            "очередь получателя удержана под потолком: {total} Б"
        );
        assert!(
            !store.propagation_list_for_dest(&dest).unwrap().is_empty(),
            "вытеснение не должно опустошать очередь целиком"
        );
    }
}
