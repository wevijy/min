// SPDX-License-Identifier: Apache-2.0
//! Обработчики входящих пакетов и helpers для построения self-announce.
//!
//! Извлечено из `min-cli/src/main.rs` при выделении `min-node` (Stage 4).
//! Эти функции вызываются из `node_loop` для каждого `TransportEvent::Packet`.

use min_identity::ADDRESS_LEN;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use min_packet::link::{
    compute_link_id, signalling_bytes, signed_data_for_proof, LinkProof, LinkRequest, RNS_MTU,
    SIGNALLING_MODE,
};
use min_packet::{AnnouncePacket, DataPacket};
use min_path::PathTable;
use min_ratchet::pair_registry::PairRegistry;
use min_transport::{Transport, TransportAddr};
use rand::Rng;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::clock::Clock;
use crate::events::{
    AnnounceOutcome, DataOutcome, LinkOutcome, LinkRole, LxmfOutcome, ProofOutcome,
};
use crate::link_state::{self, LinkRegistry};
use crate::node::ttl_deadline;
use crate::nonce_cache::NonceTracker;
use crate::pair_intake::PairCounter;

/// Nonce domain of a one-packet envelope under a pair (TASK-170 §5). The
/// Link path leaves bytes `[24..32]` zero, so a non-zero domain keeps the two
/// receivers' spaces apart; `0x01` was the retired classic envelope's.
const NONCE_DOMAIN_PAIR: u8 = 0x02;

/// What an inbound pair made of a single packet (TASK-170 §5).
enum PairOpen {
    /// Opened under a live pair of `sender` that expires at `expires_at`.
    Opened {
        sender: [u8; ADDRESS_LEN],
        expires_at: u64,
        plaintext: Vec<u8>,
    },
    /// Shaped as an envelope to us, but its hint names no live pair.
    Unknown,
    /// Not a pair envelope: too short, non-contributory, or failed AEAD.
    NotPair,
}

/// Open `token` as a one-packet envelope under a live inbound pair of
/// `registry`; a pair past `expires_at` (unix seconds) opens nothing.
fn open_under_pair(
    me: &PrivateIdentity,
    token: &[u8],
    registry: &mut PairRegistry,
    now: u64,
) -> PairOpen {
    let mut sender = None;
    let opened = min_crypto::pair_envelope::open(me, token, |id| {
        let held = registry.inbound(id).filter(|held| held.expires_at > now)?;
        sender = Some((held.sender, held.expires_at));
        Some(held.seed.clone())
    });
    match (opened, sender) {
        (Ok(opened), Some((sender, expires_at))) => {
            registry.inbound_seed(&opened.pair_id, now);
            PairOpen::Opened {
                sender,
                expires_at,
                plaintext: opened.plaintext,
            }
        }
        (Err(min_crypto::pair_envelope::PairEnvelopeError::UnknownPair { .. }), _) => {
            PairOpen::Unknown
        }
        _ => PairOpen::NotPair,
    }
}

/// Unix seconds on the axis announce emission stamps are written on: the
/// node's [`Clock`], the wall clock in production. A received stamp is
/// bounded on the same axis (TASK-205). TASK-230: under a virtual clock the
/// stamp moves with the scene, as a device's moves with the day; on the
/// host's wall clock it stood still for a whole run of `min-sim`, and an
/// announce was no sign of life.
fn emission_now_secs(clock: Clock) -> u64 {
    clock.unix_ms() / 1000
}

/// Test `random_hash` whose emission stamp lies in the past (TASK-205 refuses
/// stamps ahead of the clock): `tag` in the random half and in the low four
/// stamp bytes, so a larger tag still means a later stamp.
#[cfg(test)]
pub(crate) fn past_stamp(tag: u8) -> [u8; 10] {
    [tag, tag, tag, tag, tag, 0, tag, tag, tag, tag]
}

/// 5 random + 5 big-endian unix-seconds — формат reference RNS `Identity.get_random_hash`.
pub fn generate_random_hash() -> [u8; 10] {
    random_hash_at(Clock::real())
}

/// [`generate_random_hash`] stamped on `clock` (TASK-230).
pub fn random_hash_at(clock: Clock) -> [u8; 10] {
    let mut out = [0u8; 10];
    rand::rng().fill_bytes(&mut out[..5]);
    let bytes = emission_now_secs(clock).to_be_bytes();
    out[5..].copy_from_slice(&bytes[3..8]);
    out
}

/// Собрать AnnouncePacket с нашим LXMF-destination и random_hash.
///
/// `app_data` — уже закодированная полезная нагрузка announce (MSGR-PROFILE:
/// `profile::encode(name, status)`); собирается один раз в `node_loop` как
/// loop-local `announce_app_data`, поэтому **содержимое** визитки у всех
/// announce-сайтов (тик, propagation, PathRequest-reply, ResolveContact) одно.
///
/// **Байт-идентичности между ними больше нет, и это намеренно**
/// (`PATH-RESPONSE-CONTEXT`): ответ на path-request собирается
/// [`build_path_response_announce`] и несёт контекст `0x0B`. Прежний инвариант
/// «все announce-сайты байт-идентичны» означал, что на трассе ответ на запрос
/// пути неотличим от периодической визитки, — то есть терял ровно то
/// различение, ради которого RNS этот контекст и завёл.
pub fn build_self_announce(
    me: &PrivateIdentity,
    app_data: &[u8],
    my_lxmf_dest: &Destination,
    clock: Clock,
) -> AnnouncePacket {
    AnnouncePacket::build(me, my_lxmf_dest, random_hash_at(clock), app_data)
}

/// `PATH-RESPONSE-CONTEXT`: наша визитка **как ответ на path-request** —
/// то же содержимое, что у тиковой, плюс контекст `0x0B`
/// ([`min_packet::announce::CONTEXT_PATH_RESPONSE`]). RNS делает это через
/// `destination.announce(path_response=True)` (`Transport.py:2930`).
///
/// Отдельная функция, а не флаг на месте: продюсер обязан быть пинуемым
/// тестом, иначе «мы ставим контекст» проверялось бы только сценой, где число
/// path-request'ов плавает от seed'а к seed'у.
///
/// Подпись это не задевает: `build_signed_data` покрывает
/// `destination_hash ‖ public_key ‖ name_hash ‖ random_hash ‖ app_data`, а
/// контекст-байт в неё не входит — поэтому пометка не ломает `verify` у
/// принимающей стороны и не двигает golden-вектор визитки.
pub fn build_path_response_announce(
    me: &PrivateIdentity,
    app_data: &[u8],
    my_lxmf_dest: &Destination,
    clock: Clock,
) -> AnnouncePacket {
    let mut answer = build_self_announce(me, app_data, my_lxmf_dest, clock);
    answer.is_path_response = true;
    answer
}

/// `ANNOUNCE-SEND-NO-MTU-GATE`: собрать провод визитки, **зафиксировав** выход
/// за бюджет релея.
///
/// До этой правки путь announce не звал `mtu::ensure_relayable` ни разу — ни
/// тик, ни ответ на path-request, ни визитка propagation-узла. Гарантию даёт не
/// эта проверка, а бюджет профиля (`profile::ANNOUNCE_APP_DATA_BUDGET`,
/// сторожится `worst_case_announce_fits_the_relay_budget`); здесь — сторож на
/// случай нового поля в `app_data`: тогда в логе будет причина, а не молчаливая
/// невидимость узла за первым же релеем.
///
/// Почему не отказ, а запись в лог: своя визитка — единственный способ быть
/// найденным. Уронить её отправку значит выключить узел из сети ради того,
/// чтобы он не отправил слишком длинный пакет. Тот же выбор и по той же
/// причине, что у [`crate::sender`] на пути обычного сообщения.
pub fn announce_wire_observed(packet: &AnnouncePacket, path: &'static str) -> Vec<u8> {
    let wire = packet.to_bytes();
    if let Err(e) = min_packet::mtu::ensure_relayable(&wire) {
        warn!(
            path,
            len = e.len,
            budget = e.max,
            "ANNOUNCE-SEND-NO-MTU-GATE: своя визитка за бюджетом релея — \
             по TCP/BLE уедет, но за первым же релеем не пройдёт MTU 500"
        );
    }
    wire
}

/// Загрузить snapshot known_destinations с диска и засеять in-RAM PathTable.
/// Записи старше DEFAULT_PATH_TTL пропускаются (de facto startup-GC).
///
/// `KNOWN-DEST-NEVER-PURGED`: пропустить строку при чтении и удалить её —
/// разные вещи, и до сих пор делалось только первое. Здесь же таблица и
/// чистится: просроченные строки и всё сверх RAM-потолка уходят с диска, а не
/// продолжают его занимать. Это стартовая уборка, а не периодическая;
/// периодическая должна стоять рядом с `path_table.gc` в тике `node_loop`.
///
/// `PATH-WARMUP-UNORDERED-OVER-CAP`: грузятся самые свежие
/// [`min_path::MAX_KNOWN_DESTINATIONS`] строк, и `last_seen` каждой выводится
/// из её собственной отметки на диске. Раньше всем ставилось одно и то же
/// `now`, поэтому при переполнении `min_by_key` выбирал среди РАВНЫХ по
/// порядку обхода `HashMap` — какие пути переживут старт, решал не возраст.
pub fn warm_up_path_table(clock: Clock, store: &min_store::Store, table: &mut PathTable) {
    let now_ms = clock.unix_ms_i64();
    let ttl_ms = min_path::DEFAULT_PATH_TTL.as_millis() as i64;
    match store.known_dest_prune(min_path::MAX_KNOWN_DESTINATIONS, ttl_ms, now_ms) {
        Ok(0) => {}
        Ok(pruned) => info!(pruned, "known_destinations: startup-уборка"),
        Err(e) => warn!(error = %e, "known_dest_prune failed — таблица не убрана"),
    }
    let mut loaded = match store.known_dest_load_recent(min_path::MAX_KNOWN_DESTINATIONS) {
        Ok(l) => l,
        Err(e) => {
            warn!(error = %e, "known_dest_load_recent failed — warm-up skipped");
            return;
        }
    };
    // `PATH-WARMUP-UNORDERED-OVER-CAP`: с диска строки приходят СВЕЖИМИ ВПЕРЁД
    // (`ORDER BY last_seen_ms DESC`) — так выбираются те самые
    // `MAX_KNOWN_DESTINATIONS`, которые стоит поднимать. Но засевать в этом же
    // порядке нельзя: RAM-потолок вытесняет самую старую из уже лежащих,
    // поэтому засеянная последней — то есть самая старая — вытеснила бы более
    // свежую. Порядок выбора и порядок засева здесь противоположны, и разводит
    // их именно этот разворот; менять на `ASC` в SQL было бы неверно, там
    // сортировка отвечает за ВЫБОР строк, а не за порядок вставки.
    loaded.reverse();
    let mut warmed = 0usize;
    let mut stale = 0usize;
    let mut unbound = 0usize;
    let now_instant = clock.now();
    for kd in loaded {
        if now_ms.saturating_sub(kd.last_seen_ms) > ttl_ms {
            stale += 1;
            continue;
        }
        // `LINK-PQ-UPGRADE` §6.4 item 6: a peer identity kept after M3 without
        // any path. Seeding it would invent a direct neighbour; the identity is
        // still read from disk by `bound_identity`.
        if kd.hops == crate::pq_bundle_session::NO_PATH_HOPS {
            continue;
        }
        // ANNOUNCE-A2: identity_pub персистится в двух видах — hybrid (2016B,
        // S8c bound: hash() = адрес) и core-only (64B, PQ-бандл ещё не
        // получен). Второй вид тоже поднимаем: путь к пиру не должен зависеть
        // от того, качали ли мы уже его PQ-ключ. Классический путь
        // (X25519-шифрование, Ed25519-verify) работает на core-ключах.
        let pub_id = match PublicIdentity::from_stored_bytes(&kd.identity_pub) {
            Ok(p) => p,
            Err(e) => {
                warn!(error = %e, "warm-up: bad identity_pub, skip");
                continue;
            }
        };
        if !pub_id.is_pq_bound() {
            unbound += 1;
        }
        let entry = min_path::PathEntry {
            public_identity: pub_id,
            hops: kd.hops,
            transport_id: kd.next_hop,
            app_data: Vec::new(),
            // `PATH-WARMUP-UNORDERED-OVER-CAP`: возраст записи переносится с
            // диска, а не обнуляется. `checked_sub` — потому что `Instant` не
            // умеет уходить раньше старта процесса: там, где отметка старше
            // самого процесса, берём момент старта (запись всё равно самая
            // старая из возможных).
            last_seen: now_instant
                .checked_sub(Duration::from_millis(
                    now_ms.saturating_sub(kd.last_seen_ms).max(0) as u64,
                ))
                .unwrap_or(now_instant),
            // PKT-F15: снапшот на диске визитку не хранит ⇒ отвечать за этот
            // путь на чужой path-request мы не сможем, пока не услышим свежую.
            announce_wire: None,
        };
        table.seed(kd.dest_hash, entry);
        warmed += 1;
    }
    if warmed + stale > 0 {
        // `unbound` — сколько путей подняты без PQ-ключа. Это не ошибка, а
        // объём работы для ленивой подтяжки бандла (A4).
        info!(warmed, stale, unbound, "PathTable warm-up from disk");
    }
}

/// `ANNOUNCE-REBINDS-ROUTE-FOR-CORE-ONLY-PEER`: core-ключ, УЖЕ привязанный к
/// этому адресу, независимо от того, замкнут ли он PQ-бандлом.
///
/// Отличается от [`crate::pq_bundle_session::bound_identity`] вопросом, а не
/// источником: тот отвечает «проверен ли пир» и потому отбрасывает core-only
/// запись, а здесь нужно «какой ключ занял слот». Оба носителя по построению
/// держат ПЕРВЫЙ увиденный ключ — RAM через `kept_identity` в
/// `PathTable::record_at`, диск через `DO UPDATE SET` без `identity_pub`, —
/// поэтому это одно значение, а не два мнения. Спрашиваются оба, потому что
/// `PathTable::gc` может убрать RAM-запись при живой строке на диске.
///
/// Возвращается `None` ровно тогда, когда об адресе не известно ничего: слот
/// свободен, визитку принимаем как TOFU-подсказку (цена слима A5,
/// зафиксирована в `unknown_peer_announce_is_accepted_as_core_only_hint`).
fn pinned_core_key(
    dest: &[u8; ADDRESS_LEN],
    table: &PathTable,
    store: Option<&min_store::Store>,
) -> Option<[u8; min_identity::CORE_PUBLIC_LEN]> {
    table
        .get(dest)
        .map(|e| e.public_identity.to_bytes())
        .or_else(|| {
            store
                .and_then(|s| s.known_dest_get(*dest).ok().flatten())
                .and_then(|kd| PublicIdentity::from_stored_bytes(&kd.identity_pub).ok())
                .map(|id| id.to_bytes())
        })
}

/// `ANNOUNCE-A5-COREONLY-TOFU` + `GROUP-FABRICATED-IN-OWNERS-NAME`: снять
/// **непроверенный** слот адреса с обоих носителей. Возвращает
/// `(строка снята, путь снят)`.
///
/// Вызывается по доказательству ошибочности записи: сегодня это
/// `PqBundleError::AddressMismatch` (бандл приехал и не сошёлся с адресом) и
/// расхождение ключа слота с ключом, прочитанным человеком с экрана в QR
/// (design `GROUP-ROLE-CERTS-V2`).
///
/// # Почему функция, а не два вызова подряд
///
/// Вердикт «запись непроверенная» выносит ровно один из двух носителей —
/// хранилище, где условие `length(identity_pub) = CORE_PUBLIC_LEN` стоит **в
/// самом SQL** и hybrid-строку не удаляет никогда, чей бы код его ни позвал.
/// У [`PathTable::remove`] такого условия нет вовсе: это безусловный
/// `HashMap::remove`, о проверенности он не знает ничего. Позови их
/// независимо — и адрес, замкнутый PQ-бандлом, терял бы путь, то есть
/// оговорка «проверенную запись правило не сдвинет» была бы верна ровно
/// наполовину.
///
/// Поэтому порядок здесь несущий, а связка — «и», а не «и то, и другое»:
/// хранилище решает, путь исполняет.
pub fn drop_unverified_slot(
    store: &min_store::Store,
    table: &mut PathTable,
    dest_hash: [u8; ADDRESS_LEN],
) -> (bool, bool) {
    let forgotten = match store.known_dest_forget_unverified(dest_hash) {
        Ok(v) => v,
        Err(e) => {
            warn!(error = %e, destination = %hex::encode(dest_hash),
                  "known_dest_forget_unverified failed — слот не снят");
            return (false, false);
        }
    };
    let path_removed = forgotten && table.remove(&dest_hash);
    (forgotten, path_removed)
}

/// Обработать входящий announce: verify подписи, persist в known_destinations,
/// record в PathTable. Возвращает `Some(AnnounceOutcome)` если verify прошёл,
/// `None` если announce отвергнут.
///
/// ANNOUNCE-A5: перед verify поднимаем **уже проверенную** identity этого
/// адреса, если она у нас есть. Слим-визитка PQ-ключа не несёт, поэтому адрес
/// в ней проверяем ровно тогда, когда ключ известен из PQ-бандла — и тогда
/// подделка отвергается (`DestinationMismatch`), то есть путь известного пира
/// перехватить нельзя. Для незнакомого адреса проверять нечем: визитка даёт
/// только «путь туда есть», а личность замкнёт бандл (A4).
pub fn handle_incoming_announce(
    clock: Clock,
    announce: &AnnouncePacket,
    table: &mut PathTable,
    store: Option<&min_store::Store>,
) -> Option<AnnounceOutcome> {
    // `PATH-RECORD-HAS-NO-HOPS-CEILING`: RNS держит потолок хопов в том же
    // условии, что и приём пути (`Transport.py:1737`: `packet.hops <
    // PATHFINDER_M+1`). У нас потолок стоял только на релее
    // (`relay::MAX_HOPS`), а приём писал запись при любом `hops` до 255 —
    // защита была одна, и её отсутствие здесь означало, что путь с заведомо
    // невозможного расстояния всё равно занимает слот. Константа та же самая,
    // а не её копия: два числа разошлись бы молча.
    if announce.hops > crate::relay::MAX_HOPS {
        warn!(
            hops = announce.hops,
            max = crate::relay::MAX_HOPS,
            destination = %hex::encode(announce.destination_hash),
            "announce за потолком хопов — путь не пишем"
        );
        return None;
    }
    // `ANNOUNCE-REBINDS-ROUTE-FOR-CORE-ONLY-PEER`: остаток закрытой
    // `ANNOUNCE-CORE-ONLY-REBINDS-IDENTITY`. Та закрыла КЛЮЧИ на обоих
    // носителях, но МАРШРУТ оставила сменяемым, и это было сознательно: после
    // слима A5 визитка всегда core-only, значит для пира, чей PQ-бандл ещё не
    // подтянут, она — единственный источник `next_hop`. Запретить core-only
    // визитке трогать путь нельзя: узел перестал бы освежать маршрут почти ко
    // всем.
    //
    // Но «той же визитке» и «любой визитке» — разные разрешения. Адрес
    // коммитит к core-ключам (`PublicIdentity::hash` хеширует их вместе с
    // ML-DSA), поэтому у ЧЕСТНОЙ визитки на занятый адрес core-ключ ровно тот,
    // что уже стоит в записи; подобрать другой = сломать SHA-256. Значит
    // сверка с занявшим слот ключом штатное обновление пути пропускает целиком
    // и отсекает ровно перехват. Без неё `verify` адрес не сверял вовсе
    // (сверка стоит под `if let Some(mldsa_public)`), и визитка с чужими
    // core-ключами доезжала до `known_dest_upsert` и `PathTable::record_at`.
    //
    // Схождение сети это не ломает: TOFU-первопроходца по-прежнему сменяет
    // документированный путь `ANNOUNCE-A5-COREONLY-TOFU` —
    // `known_dest_forget_unverified` + `PathTable::remove` по доказательству
    // `PqBundleError::AddressMismatch`, — а он чистит ОБА носителя, то есть и
    // эту привязку.
    if let Some(pinned) = pinned_core_key(&announce.destination_hash, table, store) {
        if pinned != announce.public_key {
            warn!(
                destination = %hex::encode(announce.destination_hash),
                "визитка с чужим core-ключом на занятый адрес — путь не трогаем"
            );
            return None;
        }
    }
    let known = crate::pq_bundle_session::bound_identity(&announce.destination_hash, table, store);
    let known_mldsa = known.as_ref().and_then(|id| id.mldsa_public());
    match announce.verify(known_mldsa) {
        Ok(pub_id) => {
            // SEC-7: app_data несёт display-name (PII) — логируем только длину.
            tracing::info!(
                destination = %hex::encode(announce.destination_hash),
                address_verified = known_mldsa.is_some(),
                app_data_len = announce.app_data.len(),
                "announce received"
            );
            if let Some(s) = store {
                // ANNOUNCE-A2: персистим в том виде, в каком знаем пира. После
                // A5 визитка всегда core-only (64B) — и это не потеря: hybrid
                // приезжает бандлом, а core-only upsert по конструкции не может
                // затереть уже добытый PQ-материал (см. `known_dest_upsert`).
                let identity_pub = pub_id.stored_bytes();
                let entry = min_store::known_dest::KnownDest {
                    dest_hash: announce.destination_hash,
                    identity_pub,
                    next_hop: announce.transport_id,
                    hops: announce.hops,
                    last_seen_ms: clock.unix_ms_i64(),
                    // ANNOUNCE-A5: офлайн ML-KEM пре-ключ больше не ездит в
                    // announce (`prekey_len = 0`) — его единственный источник
                    // теперь PQ-бандл (A3b). Разбирать его отсюда значило бы
                    // держать второй, всегда пустой путь к тому же полю.
                    prekey: None,
                };
                if let Err(e) = s.known_dest_upsert(&entry) {
                    warn!(error = %e, "known_dest_upsert failed");
                }
            }
            // Хеш проверенной identity — только если она у нас есть. У
            // core-only записи `hash()` даёт хеш core-ключей той же ширины:
            // значение, которое выглядит адресом, но им не является (класс A1),
            // поэтому наружу отдаём `None`, а не правдоподобный мусор.
            let identity_hash = known.as_ref().map(|id| id.hash());
            // `SIM-PATHTABLE-REAL-CLOCK`: отметка берётся у [`Clock`], а не у
            // `Instant::now()` внутри `PathTable::record`. Под виртуальными
            // часами (min-sim) шкалы расходятся: `last_seen` жил на wall-оси,
            // а `PathTable::gc` сравнивает его с `clock.now()` — то есть с
            // виртуальной. Инвариант `Clock` («под Virtual ВСЕ mono-значения
            // узла происходят из `clock.now()`») здесь нарушался.
            table.record_announce_at(announce, pub_id, clock.now(), emission_now_secs(clock));
            Some(AnnounceOutcome {
                destination_hash: announce.destination_hash,
                identity_hash,
                app_data: announce.app_data.clone(),
            })
        }
        Err(e) => {
            warn!(error = %e, destination = %hex::encode(announce.destination_hash), "rejected invalid announce");
            None
        }
    }
}

/// SEC flood-guard: максимум записей в `inbound_spool`. Переполнение = drop
/// как до spool.
///
/// Прежний комментарий обещал «каждая — sealed DM ≤ нескольких КБ ⇒ суммарно
/// ~единицы МБ». Обещание пережило свою посылку: константу не трогали,
/// изменился её ВХОД. Follow-up завёл второй сайт — [`ingest_link_lxmf`] зовёт
/// [`spool_locked_inbound`] для Resource-over-Link крупных вложений, и туда
/// приезжает вложение целиком.
///
/// Замер (`tests/spool_flood_guard_counts_bytes.rs`, дерево до правки): 12
/// сообщений с вложением ⇒ **524 457 байт на строку**, страж при этом видит
/// «12 из 500» и молчит. Потолок был **250 МиБ**, а не «единицы МБ», то есть
/// исчерпание диска телефона.
///
/// Само вложение упирается не в `MAX_EFFICIENT_SIZE` (1 МиБ), как можно было
/// бы решить по Resource-пути, а в `min_lxmf` `MAX_BIN_OR_STR_BYTES` = 512
/// КиБ: замер порога 524_288 ⇒ `files=1`, 524_289 ⇒ `files=0`. Отсюда и
/// «250», а не «500».
const MAX_SPOOL_ROWS: i64 = 500;

/// SEC flood-guard, вторая ось: потолок спула в БАЙТАХ.
///
/// Одной оси строк мало — счёт строк ничего не знает о размере строки, а
/// разница между ними на этом пути трёхтысячекратная (153 Б у голого DM
/// против 524 457 Б у DM с вложением; оба числа сняты прибором выше).
///
/// Точная форма — `SELECT SUM(length(sealed))` — потребовала бы нового метода
/// в `min-store`; здесь бюджет держится тем, что **разрешённое число строк
/// зависит от размера той, которую собираются записать**
/// ([`spool_row_allowance`]). Для потока однородных записей — а флуд именно
/// такой — это тот же бюджет; для смеси размеров он даёт то же самое с
/// точностью до одной самой крупной строки, потому что крупную отвергают,
/// как только строк набралось больше её собственной квоты.
const MAX_SPOOL_BYTES: usize = 32 * 1024 * 1024;

/// Накладные расходы `seal_to_self` поверх полезной нагрузки записи.
///
/// Измерено на сцене замера: вложение 524 288 Б ⇒ sealed-строка 524 457 Б
/// под классической печатью; печать к эпохе 0 (TASK-170 шаг 6) длиннее на
/// ML-KEM-шифртекст и заголовок офлайн-конверта. Пин —
/// `spool_seal_overhead_tests`.
/// Бюджет считается по нагрузке, поэтому фактический объём на диске выше не
/// более чем на `строк × SPOOL_SEAL_OVERHEAD`.
const SPOOL_SEAL_OVERHEAD: usize = 1763;

/// Сколько строк спула разрешено, если очередная весит `record_bytes`.
///
/// Голый DM (сотни байт) получает прежние [`MAX_SPOOL_ROWS`] — поведение
/// мелких сообщений правка не меняет. DM с вложением в 512 КиБ получает
/// 62 строки, то есть те же 32 МиБ.
fn spool_row_allowance(record_bytes: usize) -> i64 {
    let weighed = MAX_SPOOL_BYTES / (record_bytes + SPOOL_SEAL_OVERHEAD).max(1);
    MAX_SPOOL_ROWS.min(weighed as i64).max(1)
}

/// FT-net4 bug-2/7 (sealed inbound spool): `inbox_insert` упал. Если причина —
/// `Locked` (DEK свёрнут в фоне) и включена фоновая доставка, не теряем
/// сообщение: пакуем поля в [`crate::spool::SpoolRecord`], запечатываем к
/// своей эпохе 0 (`seal_to_self` — DEK не нужен, безопасно при locked) и
/// кладём raw в opaque `spool_append` (пишет при locked).
/// `drain_inbound_spool` на foreground распечатает и перенесёт
/// в inbox + emit. Возвращает `true`, если запись ушла в spool. Любая иная
/// ошибка (или toggle OFF) — текущий warn+drop. Зовётся из ОБОИХ путей приёма:
/// opportunistic direct-LXMF (`handle_incoming_data`, inline image/files) И
/// Resource-over-Link крупных вложений (`ingest_link_lxmf` — follow-up закрыт,
/// `me`/toggle протянуты в сигнатуру). `SpoolRecord` v2 несёт вложение ⇒ drain
/// восстановит. См. `crate::spool` (module doc).
/// A message the group handlers consume. A locked store must not spool it
/// as a 1-1 row: the row keeps none of these fields, and the MLS handshake
/// would be lost with them. One list for both spool sites — the copies had
/// drifted, and the fragments of a Welcome cut over the MTU were spooled
/// with the join they carried (TASK-252, scene (ж) in `min-sim`).
fn carries_group_meta(lxmf: &min_lxmf::LxmfMessage) -> bool {
    lxmf.kp_request
        || lxmf.kp_response.is_some()
        || lxmf.mls_welcome.is_some()
        || lxmf.mls_commit.is_some()
        || lxmf.group_msg.is_some()
        || lxmf.group_catchup.is_some()
        || lxmf.group_nack.is_some()
        || lxmf.group_ack.is_some()
        || lxmf.group_meta_frag.is_some()
        || lxmf.member_block.is_some()
        || lxmf.welcome_relay.is_some()
        || lxmf.mls_left.is_some()
        || lxmf.mls_kicked.is_some()
        || lxmf.qr_invite_token.is_some()
}

fn spool_locked_inbound(
    store: &min_store::Store,
    insert_err: &min_store::StoreError,
    me: &PrivateIdentity,
    background_delivery: bool,
    lxmf: &min_lxmf::LxmfMessage,
    received_at: i64,
    // PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER: хэш едет в spool вместе с телом.
    // Считать его на drain'е было бы не из чего — подписанного wire'а там уже
    // нет, а восстановить его из полей записи нельзя байт-в-байт.
    msg_hash: [u8; min_identity::TRUNCATED_HASH_LEN],
) -> bool {
    if !matches!(insert_err, min_store::StoreError::Locked) {
        warn!(error = %insert_err, "inbox_insert failed");
        return false;
    }
    if !background_delivery {
        warn!("inbox_insert Locked + фоновая доставка OFF — drop");
        return false;
    }
    // SEC: flood-guard — без капа verified-пир мог бы заливать сообщения,
    // пока приложение свёрнуто, и забить диск (unbounded inbound_spool).
    // Err от spool_count = fail-closed drop (та же деградация, что и до spool).
    //
    // Нагрузка считается ДО `seal_to_self`: обречённая запись не должна
    // покупать себе гибридную печать по полумегабайту.
    let record_bytes = lxmf.content.len()
        + lxmf.title.len()
        + lxmf.reply_quote.as_ref().map_or(0, |q| q.len())
        + lxmf.image.as_ref().map_or(0, |(t, d)| t.len() + d.len())
        + lxmf
            .files
            .first()
            .map_or(0, |(name, data)| name.len() + data.len());
    append_sealed_to_spool(store, record_bytes, received_at, || {
        crate::spool::seal_to_self(me, &spool_record(lxmf, received_at, msg_hash))
    })
}

/// The spool row of an LXMF [`spool_locked_inbound`] keeps.
fn spool_record(
    lxmf: &min_lxmf::LxmfMessage,
    received_at: i64,
    msg_hash: [u8; min_identity::TRUNCATED_HASH_LEN],
) -> crate::spool::SpoolRecord {
    let title = if lxmf.title.is_empty() {
        None
    } else {
        Some(lxmf.title.clone())
    };
    let reply_quote = lxmf.reply_quote.as_ref().map(|q| q.as_bytes().to_vec());
    crate::spool::SpoolRecord {
        source_hash: lxmf.source_hash,
        title,
        content: lxmf.content.clone(),
        received_at,
        ttl_secs: lxmf.ttl_secs,
        reply_quote,
        lxmf_timestamp: lxmf.timestamp,
        // FT-net4 bug-2/7 follow-up: inline-вложения переживают locked-DEK.
        // inbox персистит лишь первый файл ⇒ спулим первый (паритет drain).
        image: lxmf.image.clone(),
        file: lxmf.files.first().cloned(),
        msg_hash: Some(msg_hash),
    }
}

/// TASK-219: the group half of [`spool_locked_inbound`]. A group message is
/// decrypted before its row is written and MLS has spent its key, so a row
/// a locked store refused goes to the spool or is lost. The same toggle and
/// flood guard hold. Returns whether it went.
pub(crate) fn spool_locked_group_message(
    store: &min_store::Store,
    me: &PrivateIdentity,
    background_delivery: bool,
    rec: &crate::spool::GroupSpoolRecord,
) -> bool {
    if !background_delivery {
        warn!("group_inbox_insert Locked + фоновая доставка OFF — drop");
        return false;
    }
    let record_bytes = rec.group_id.len() + rec.sender_key.len() + rec.body.len();
    append_sealed_to_spool(store, record_bytes, rec.recv_ts_ms, || {
        crate::spool::seal_group_to_self(me, rec)
    })
}

/// The flood guard, the seal and the append both spool kinds share. The
/// guard runs before `seal`: a doomed row buys no hybrid seal.
fn append_sealed_to_spool(
    store: &min_store::Store,
    record_bytes: usize,
    received_at: i64,
    seal: impl FnOnce() -> Result<Vec<u8>, crate::spool::SpoolError>,
) -> bool {
    let allowance = spool_row_allowance(record_bytes);
    match store.spool_count() {
        Ok(n) if n >= allowance => {
            warn!(
                rows = n,
                allowance, record_bytes, "inbound_spool полон — drop (flood guard)"
            );
            return false;
        }
        Ok(_) => {}
        Err(e) => {
            warn!(error = %e, "spool_count failed — drop (fail-closed)");
            return false;
        }
    }
    let sealed = match seal() {
        Ok(sealed) => sealed,
        Err(e) => {
            warn!(error = %e, "spool seal failed (Locked-inbound drop)");
            return false;
        }
    };
    match store.spool_append(&sealed, received_at) {
        Ok(_) => true,
        Err(e) => {
            warn!(error = %e, "spool_append failed (Locked-inbound drop)");
            false
        }
    }
}

/// Несёт ли LXMF мета-груз, ради которого он и построен. Такой пакет
/// пуст по `content`/`title` — весь смысл лежит в `fields[0xFD]` — и в
/// 1-1 историю попадать не должен: там он виден пользователю пустой
/// строкой.
///
/// Перечисление ОДНО на оба приёмника (`handle_incoming_data` —
/// одиночный пакет, [`ingest_link_lxmf`] — груз, собранный Resource'ом).
/// Раньше список был скопирован в оба места, и правили его по одному
/// полю за раз: комментарии рядом хранят два таких захода — «пустая
/// строка на каждый chat-open/флип» (добавили `noss`/`ss_taken`) и «на
/// каждый role-change/block fan-out» (добавили `role_change`/
/// `member_block`). Групповые и roster-поля не добавил ни один из них,
/// поэтому здесь перечислен весь класс сразу: 1-1, roster и MLS.
///
/// `channel_id` намеренно не тут — channel-post несёт непустой content и
/// отсекается отдельным `is_channel_post` (это roster-история, а не
/// пустышка).
fn carries_meta_payload(lxmf: &min_lxmf::LxmfMessage) -> bool {
    // 1-1 мета.
    lxmf.read_to.is_some()
        || lxmf.delivery_ack.is_some()
        || lxmf.reaction.is_some()
        || lxmf.edit_ref.is_some()
        || lxmf.delete_target_ts.is_some()
        || lxmf.typing
        || lxmf.noss.is_some()
        || lxmf.nofwd.is_some()
        || lxmf.avatar.is_some()
        || lxmf.ss_taken
        // Roster: членство и модерация.
        || lxmf.member_block.is_some()
        || lxmf.roster_leave.is_some()
        || lxmf.roster_remove.is_some()
        || lxmf.roster_join_sig.is_some()
        || lxmf.roster_invite_blob.is_some()
        // Group (MLS): one list with the spool gate (TASK-255: this copy
        // missed `group_ack` and `group_meta_frag`, and each left an empty
        // letter in the 1-1 history).
        || carries_group_meta(lxmf)
}

/// Both delivery proofs — transport and LXMF — for `packet_hash`, in the
/// order the sender expects them.
fn push_delivery_proofs(
    out: &mut DataOutcome,
    packet_hash: [u8; min_identity::TRUNCATED_HASH_LEN],
    me: &PrivateIdentity,
) {
    for kind in [min_packet::ProofKind::Packet, min_packet::ProofKind::Lxmf] {
        out.proofs
            .push(min_packet::ProofPacket::build(packet_hash, kind, me).to_bytes());
    }
}

/// Обработать входящий DATA-пакет (single destination).
///
/// Возвращает PROOF-байты + опциональный `LxmfOutcome` (если payload оказался
/// корректным LXMF-сообщением, не обязательно verified).
///
/// Holds no pairs, so a single packet to the delivery address opens nothing
/// here (TASK-170 §8); it still takes a pair ack and propagation traffic.
#[allow(clippy::too_many_arguments)]
pub fn handle_incoming_data(
    clock: Clock,
    data: &DataPacket,
    me: &PrivateIdentity,
    my_lxmf_dest_hash: &[u8; ADDRESS_LEN],
    my_propagation_dest_hash: Option<&[u8; ADDRESS_LEN]>,
    table: &PathTable,
    store: Option<&min_store::Store>,
    background_delivery: bool,
    gate: &crate::propagation::PropagationGate,
    nonce_tracker: &mut NonceTracker,
) -> DataOutcome {
    handle_incoming_data_paired(
        clock,
        data,
        me,
        my_lxmf_dest_hash,
        my_propagation_dest_hash,
        table,
        store,
        background_delivery,
        gate,
        nonce_tracker,
        None,
    )
}

/// [`handle_incoming_data`] that also opens one-packet envelopes under the
/// inbound pairs of `pairs` (TASK-170 §5).
#[allow(clippy::too_many_arguments)]
pub fn handle_incoming_data_paired(
    clock: Clock,
    data: &DataPacket,
    me: &PrivateIdentity,
    my_lxmf_dest_hash: &[u8; ADDRESS_LEN],
    my_propagation_dest_hash: Option<&[u8; ADDRESS_LEN]>,
    table: &PathTable,
    store: Option<&min_store::Store>,
    background_delivery: bool,
    gate: &crate::propagation::PropagationGate,
    nonce_tracker: &mut NonceTracker,
    pairs: Option<&mut PairRegistry>,
) -> DataOutcome {
    let mut out = DataOutcome::default();
    // Link-адресованные пакеты сюда не относятся — их разбирает
    // `handle_incoming_link_data`.
    let Some(dest_hash) = data.target.as_single() else {
        return out;
    };
    let dest_is_delivery = dest_hash == my_lxmf_dest_hash;
    let dest_is_propagation = my_propagation_dest_hash.is_some_and(|h| dest_hash == h);
    if !dest_is_delivery && !dest_is_propagation {
        // `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: гейт молчал целиком.
        // Поведение не меняется — пакет по-прежнему гасится здесь и сейчас,
        // наружу уходит только отметка о том, что он погашен ЗДЕСЬ.
        out.not_our_destination = true;
        return out;
    }

    let raw = data.to_bytes();
    let packet_hash = match min_packet::compute_packet_hash(&raw) {
        Some(h) => h,
        None => {
            warn!("compute_packet_hash: buffer too short");
            return out;
        }
    };

    // C-S2 SEC-3: одиночный пакет к propagation-destination может нести
    // конверт — нода кладёт его в очередь opaque (decrypt'ить ей нечем, это и
    // есть инвариант). Опознаём разбором outer-заголовка (prefix + версия +
    // длина), а НЕ первым байтом.
    //
    // Прежняя однобайтовая подсказка ошибалась на каждом 256-м классическом
    // пакете (эфемерный X25519 равномерно случаен и начинался с 0xC0), и ради
    // этого держалась ветка «не открылось конвертом — пробуй классически».
    // Вместе с `ver=2` (`PKT-F18`) исчезла и она: открывать конверт этому пути
    // больше нечем — живой `ver=3` открывает delivery-Resource по статическому
    // ML-KEM-ключу (`node.rs`, P3-D), которого здесь нет. К delivery-
    // destination конверт поэтому и не адресуют.
    let looks_like_envelope = dest_is_propagation
        && min_crypto::propagation::parse_envelope_outer(&data.encrypted_token).is_ok();

    // TASK-197: the single-packet nonce, recorded once the packet opened and
    // marked proven once the proof went out.
    let single_nonce: [u8; 32];
    // TASK-170 §5 step 4: the sender of the pair the packet opened under.
    let pair_sender: [u8; ADDRESS_LEN];
    let plaintext = if looks_like_envelope {
        let Some(s) = store else {
            warn!("propagation envelope без store — drop");
            return out;
        };
        // Link'а нет ⇒ `LINKIDENTIFY` быть не могло ⇒ загружающий анонимен
        // и платит по общему правилу.
        let outcome = crate::propagation::ingest_propagation_envelope(
            s,
            &data.encrypted_token,
            clock.unix_ms_i64(),
            gate.anonymous(),
            &mut gate.stamp_work(),
        );
        out.propagation_ingest = Some(outcome);
        // `PKT-F10b-UPLOAD-REJECT-SILENT`: proof — ПОСЛЕ решения, а не до него.
        // Здесь он стоял первой строкой ветки, и заливающий получал
        // подтверждение приёма на конверт, который нода тут же выбрасывала:
        // это не отсутствие сигнала, а неверный сигнал. Mirror
        // `LXMRouter.py:2129-2136` — `packet.prove()` вызывается ТОЛЬКО когда
        // все сообщения передачи прошли проверку штампа.
        //
        // Назвать причину на этом пути нечем, и это структурная граница, а не
        // недоделка: одиночный пакет приходит без Link'а, обратного канала к
        // заливающему нет (конверт для ноды непрозрачен — из него не достать
        // даже адрес отправителя). Отсутствие proof'а читается заливающим как
        // «не долетело», и на этом пути это единственная правда, которую нода
        // может сказать.
        if outcome.accepted() {
            out.proofs.push(
                min_packet::ProofPacket::build(packet_hash, min_packet::ProofKind::Packet, me)
                    .to_bytes(),
            );
        } else {
            warn!(
                ?outcome,
                "propagation ingest (одиночный пакет) отклонён — proof НЕ отправляем"
            );
        }
        return out;
    } else {
        // DELIV-REPLAY-AFTER-ROW-DELETE: replay ДО decrypt — зеркало
        // Link-пути (`handle_incoming_link_data`). Единственным дедупом здесь
        // был UNIQUE-индекс по `inbox.msg_hash` (миграция 0022), но ключ
        // живёт ВНУТРИ строки: удалили строку (TTL эфемерных, удаление
        // переписки, retention-кап) — потеряли ключ — пакет проходит заново.
        // Nonce лежит в конверте и от строки не зависит.
        //
        // msg_hash сюда не годится принципиально: он считается ПОСЛЕ decrypt,
        // а ценность в том, чтобы дропнуть до него.
        //
        // TASK-170 §3.3: a pair ack travels open — it holds no secret: the
        // tag is a MAC under the seed. It carries no LXMF and is not proved:
        // the ack is itself the answer.
        if dest_is_delivery && data.context == min_packet::CONTEXT_PAIR_ACK {
            out.pair_ack = Some(data.encrypted_token.clone());
            return out;
        }
        // TASK-170 §5, §8: a single packet opens only as a one-packet
        // envelope under an inbound pair; the classic envelope is retired.
        // Its nonce sits behind the hint, so which bytes are the nonce is
        // known only once the format is, and the replay check follows the
        // open.
        let under_pair = match pairs {
            Some(registry) if dest_is_delivery => {
                open_under_pair(me, &data.encrypted_token, registry, clock.unix_ms() / 1000)
            }
            _ => PairOpen::NotPair,
        };
        let (sender, pair_expires_at, pt) = match under_pair {
            PairOpen::Opened {
                sender,
                expires_at,
                plaintext,
            } => (sender, expires_at, plaintext),
            PairOpen::Unknown => {
                out.pair_envelope = Some(PairCounter::EnvelopeUnknownPair);
                warn!("single data under a pair we do not hold, drop");
                return out;
            }
            PairOpen::NotPair => {
                warn!("не смогли расшифровать data к нашему destination");
                return out;
            }
        };
        let Some(nonce24) = min_crypto::pair_envelope::pair_nonce_of(&data.encrypted_token) else {
            warn!("single data слишком короткий для AEAD-nonce, drop");
            return out;
        };
        // Домен-байт отделяет single-пространство от link-пространства:
        // Link кладёт nonce24 в те же младшие 24B и оставляет хвост нулями.
        // Живым риском столкновение не было — оно требовало бы совпадения 24
        // случайных байт (2^-192). Ценность байта в другом и она больше: он
        // делает пространства ЯВНО непересекающимися, поэтому если один из
        // путей когда-нибудь поменяет вывод nonce_id (скажем, Link займёт
        // `[24..32]`), они не начнут сталкиваться тихо.
        let mut nonce_id = [0u8; 32];
        nonce_id[..24].copy_from_slice(&nonce24);
        nonce_id[24] = NONCE_DOMAIN_PAIR;
        if nonce_tracker.is_replay(&nonce_id, clock.unix_ms_i64()) {
            // TASK-197: a byte copy of a packet we proved is the sender's
            // resend after a lost proof — prove it again, or it resends in
            // vain. The proof signs `packet_hash` alone and needs no decrypt.
            if nonce_tracker.was_proven(&nonce_id) {
                tracing::debug!("replay of a proven single data packet, proof resent");
                push_delivery_proofs(&mut out, packet_hash, me);
            } else {
                warn!("replay detected on single data, drop");
            }
            return out;
        }
        // TASK-224: the cache above forgets after an hour or 10k nonces; the
        // pair's record of what it opened lives as long as the pair. A store
        // that refuses the write (locked) leaves the cache alone on guard.
        if let (Some(s), Some(eph)) = (
            store,
            min_crypto::pair_envelope::pair_ephemeral_of(&data.encrypted_token),
        ) {
            match s.pair_seen_insert(&eph, pair_expires_at) {
                Ok(true) => {}
                Ok(false) => {
                    warn!("replay of a single data packet its pair opened before, drop");
                    return out;
                }
                Err(e) => warn!(error = %e, "pair_seen not written, the nonce cache alone guards"),
            }
        }
        pair_sender = sender;
        // TASK-197: only an opened packet spends its nonce. Recorded before
        // the open, a garbage copy carrying the genuine nonce dropped the
        // genuine packet as a replay for the whole TTL.
        nonce_tracker.record(nonce_id, clock.unix_ms_i64());
        single_nonce = nonce_id;
        // `PROOF-SENT-BEFORE-SIGNATURE-CHECK`: proof отсюда УБРАН, он уехал за
        // проверку подписи (ниже, под `if verified`). Расшифровка знакомством
        // не является: наш core-публичный ключ едет в каждой визитке, поэтому
        // запечатать нам может кто угодно, кто слышал одну, — а мы отвечали на
        // это подтверждением приёма. Подтверждение уходило и когда LXMF вовсе
        // не разобрался (`min_lxmf::parse` ниже возвращает из функции), и
        // когда подпись известного отправителя не сошлась. У RNS решение о
        // proof'е принимает `proof_strategy` адресата, и дефолт там —
        // `PROVE_NONE` (`Destination.py:160`).
        //
        // Legacy propagation-batch (без envelope) убран под CC-1 clean break:
        // пара открывается только к delivery-destination.
        pt
    };

    let lxmf = match min_lxmf::parse(&plaintext) {
        Ok(m) => m,
        Err(e) => {
            warn!(error = %e, "не смогли распарсить LXMF");
            return out;
        }
    };
    // TASK-170 §5 step 4: a pair opens only its sender's messages. Its id is
    // public once acked, so the hint alone names nobody.
    if pair_sender != lxmf.source_hash {
        out.pair_envelope = Some(PairCounter::EnvelopeSourceMismatch);
        warn!(
            pair_sender = %hex::encode(pair_sender),
            source = %hex::encode(lxmf.source_hash),
            "pair envelope from a source other than the pair's sender, drop"
        );
        return out;
    }
    out.pair_envelope = Some(PairCounter::EnvelopeOpened);

    // source_hash теперь = LXMF delivery-dest отправителя (не identity-hash),
    // а path_table键ован dest-hash → прямой lookup вместо скана по identity.
    let source_pub: Option<PublicIdentity> = table
        .get(&lxmf.source_hash)
        .map(|entry| entry.public_identity.clone());

    // `INBOUND-VERIFIED-DOES-NOT-REQUIRE-PQ-BINDING`: подписи мало — она
    // сходится и у core-only псевдонима. `min_lxmf::verify` сверяет
    // `lxmf_source_hash(pub) == source_hash`, а `PublicIdentity::hash()` у
    // записи без ML-DSA считается по одним core-ключам, то есть адрес НЕ
    // коммитит к PQ-ключу. Значит атакующий, взявший своим адресом этот самый
    // хеш, самосогласован: слим-визитка на него принимается, и LXMF с этим
    // `source_hash` проходит `verify`. `verified` при этом шунтировал бы гейт
    // удержания ниже целиком — вместе со всеми стоками, которые он охраняет.
    let verified = source_pub.as_ref().is_some_and(|pub_id| {
        pub_id.is_pq_bound() && min_lxmf::verify(&lxmf, pub_id, &plaintext).is_ok()
    });

    // ANNOUNCE-A5: отправителя знаем, но только по слим-визитке — проверить
    // его подпись нечем. `min_lxmf::verify` сверяет `lxmf_source_hash`,
    // выводимый из ПОЛНОЙ identity, а у core-only записи её не пересчитать.
    //
    // Это ровно то же правило, что A4 ввёл для handshake'а, третьей точкой
    // входа: **непроверенная личность — повод подтянуть бандл, а не принять
    // сообщение наполовину.** Наполовину значило бы: тело срезано SEC-5,
    // meta-поля (kp_req/welcome/reaction) обнулены — и при этом proof
    // отправителю УЖЕ ушёл, то есть он считает доставленным то, что мы
    // выбросили. Поэтому выходим до любых побочных эффектов: без proof'а
    // отправитель повторит, а к повтору бандл будет подтянут.
    //
    // `A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG`: условие покрывает и третий случай —
    // отправителя, которого мы не знаем ВОВСЕ. Раньше он единственный шёл
    // дальше, и там его добивал SEC-5: `LxmfOutcome::from_parsed` при
    // `verified = false` обнуляет все поля, включая `group_msg`, — а у
    // группового fan-out'а повтора нет, так что сообщение исчезало навсегда,
    // причём с уже отправленным proof'ом. Порядок «пакет от соседа приехал
    // раньше визитки его автора» в mesh'е обычный, а не краевой: замер на
    // `group_member_relay_offline_owner` давал 3 срыва из 20.
    //
    // Проверенная подделка (`source_pub` привязан, подпись не сошлась) сюда НЕ
    // попадает — иначе очередь придержанных набивалась бы чужим мусором.
    if !verified && !source_pub.as_ref().is_some_and(|p| p.is_pq_bound()) {
        // `out.proofs.clear()` здесь больше не нужен и потому снят: до
        // проверки подписи в него ничего не кладётся
        // (`PROOF-SENT-BEFORE-SIGNATURE-CHECK`).
        out.needs_bundle = Some((lxmf.source_hash, plaintext.clone()));
        tracing::debug!(
            source = %hex::encode(lxmf.source_hash),
            known = source_pub.is_some(),
            "A5: отправитель непроверяем (не знаем вовсе либо core-only) — \
             сообщение придержано до привязки"
        );
        return out;
    }

    let verify_status = if verified {
        "verified"
    } else if source_pub.is_none() {
        "UNKNOWN-SOURCE"
    } else {
        "VERIFY-FAIL"
    };

    // SEC-7: НЕ логируем plaintext content/source в release (фильтр ≥INFO).
    tracing::debug!(
        status = verify_status,
        timestamp = lxmf.timestamp,
        content_len = lxmf.content.len(),
        "lxmf message"
    );

    // FT-net4 bug-2/7: true ⇒ сообщение ушло в sealed spool (locked-DEK путь).
    // Тогда live-outcome подавляем (`out.lxmf = None` ниже): единственный emit
    // будет на `drain_inbound_spool` после unlock — иначе двойной LxmfReceived
    // (live сейчас + drain на foreground).
    let mut spooled = false;
    // PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER: ключ дедупа входящих — тот же
    // `truncated_hash` подписанного wire'а, которым отправитель метит строку
    // очереди и который получатель возвращает в delivery-ACK'е.
    let msg_hash = min_identity::truncated_hash(&plaintext);
    let mut duplicate = false;
    if verified {
        // `PROOF-SENT-BEFORE-SIGNATURE-CHECK`: оба proof'а — транспортный и
        // LXMF-овый — уходят ЗДЕСЬ, то есть после `parse` и после того, как
        // подпись отправителя сошлась. Их порядок в `out.proofs` прежний.
        push_delivery_proofs(&mut out, packet_hash, me);
        nonce_tracker.mark_proven(&single_nonce);
        // MSGR-READ/REACT: meta-сообщения (empty content+title + либо
        // min:read_to, либо min:react_*) НЕ попадают в inbox — node.rs
        // применит к outbox/inbox через свой dispatcher. PROOF выше уже
        // отправлен (let sender knows we got it).
        // MSGR-CHANNEL C-S2: channel-post (`min:channel` set) — тоже НЕ
        // в inbox (это roster-history, не DM-thread). Иначе subscriber
        // получил бы И ChannelPostReceived И LxmfReceived с тем же
        // контентом — duplicate display. Persist channel-post = carry
        // (отдельная таблица roster_posts; UI пока live-only).
        let is_meta_msg =
            lxmf.content.is_empty() && lxmf.title.is_empty() && carries_meta_payload(&lxmf);
        let is_channel_post = lxmf.channel_id.is_some();
        if !is_meta_msg && !is_channel_post {
            if let Some(s) = store {
                let title: Option<&[u8]> = if lxmf.title.is_empty() {
                    None
                } else {
                    Some(lxmf.title.as_slice())
                };
                // MSGR-EPHEMERAL E2: один received_at для insert И expiry
                // (from-received — копия получателя; mesh-задержка не должна
                // истечь до доставки, research advisor #4). sweep удалит
                // (E1b-node-1). ttl=None ⇒ не исчезает (как раньше).
                let received_at = clock.unix_ms_i64();
                // MSGR-ATTACH/FILE persist (v17, bug-2): картинка/файл переживают
                // рестарт. MSGR-REPLY: snapshot цитаты. MSGR-READ: sender-set
                // wire-timestamp (cursor receipt'а). PROD-STORE-TX: всё одним
                // атомарным INSERT'ом вместо insert+4 сеттера (краш между ними
                // оставлял частичную строку).
                let img = lxmf.image.as_ref();
                let f0 = lxmf.files.first();
                match s.inbox_insert_full(min_store::inbox::InboxInsertFull {
                    from_hash: lxmf.source_hash,
                    title,
                    content: &lxmf.content,
                    received_at_ms: received_at,
                    expires_at_ms: ttl_deadline(received_at, lxmf.ttl_secs),
                    reply_quote: lxmf.reply_quote.as_deref().map(|q| q.as_bytes()),
                    lxmf_timestamp_f64: Some(lxmf.timestamp),
                    image_bytes: img.map(|(_, b)| b.as_slice()),
                    image_type: img.map(|(t, _)| t.as_str()),
                    file_name: f0.map(|(n, _)| n.as_bytes()),
                    file_bytes: f0.map(|(_, b)| b.as_slice()),
                    msg_hash: Some(&msg_hash),
                }) {
                    Ok(Some(_inbox_id)) => {}
                    // PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER: копия уже лежит в
                    // inbox'е. PROOF выше уже отправлен — и это правильно:
                    // молчание на дубль означало бы для отправителя потерю.
                    Ok(None) => {
                        duplicate = true;
                        tracing::debug!(
                            msg_hash = %hex::encode(msg_hash),
                            "дубль входящего 1-1 — строки не добавляем",
                        );
                    }
                    // FT-net4 bug-2/7: Err(Locked) (фон, DEK свёрнут) + toggle ON
                    // ⇒ в sealed spool вместо drop; иначе warn+drop (внутри хелпера).
                    // Спулим text-DM И inline-вложения — opportunistic image/files
                    // (single-packet под парой, `pair_send::seal_for_peer`)
                    // долетают сюда, а `SpoolRecord` v2 их несёт ⇒ drain восстановит
                    // фото/файл. Исключаем ОДИН класс — group-meta (kp/welcome/
                    // commit/group_msg/...): empty-content долетают сюда, но спул+
                    // suppress сломал бы `handle_incoming_group_meta` (node.rs гейтит
                    // `if let Some(lxmf)`), потеряв MLS-handshake в фоне. Resource-
                    // over-Link (крупные вложения) теперь спулится симметрично —
                    // `ingest_link_lxmf` зовёт тот же `spool_locked_inbound`.
                    Err(e) => {
                        if carries_group_meta(&lxmf) {
                            warn!(error = %e,
                                "inbox_insert Locked для group-meta — drop (спул+\
                                 suppress сломал бы MLS-handshake в фоне)");
                        } else {
                            spooled = spool_locked_inbound(
                                s,
                                &e,
                                me,
                                background_delivery,
                                &lxmf,
                                received_at,
                                msg_hash,
                            );
                        }
                    }
                }
            }
        }
    }

    // SEC-5: при verified=false plaintext-content наверх НЕ уходит (см.
    // `LxmfOutcome::from_parsed` — единственная точка построения).
    let mut outcome = LxmfOutcome::from_parsed(lxmf, verified);
    // UX-D-3: пакет пришёл через ретрансляторы — флаг живёт даже при
    // verified=false (это metadata пути, не plaintext-content; SEC-5
    // НЕ нарушаем).
    outcome.via_relay = data.hops > 0;
    outcome.duplicate = duplicate;
    // FT-net4 bug-2/7: если ушло в spool (locked) — НЕ отдаём live-outcome,
    // чтобы node.rs не эмитил LxmfReceived сейчас (drain эмитит на unlock).
    // PROOF'ы (out.proofs) уже отправлены — sender видит доставку, retransmit
    // не сработает; именно поэтому spool обязателен (single-shot opportunistic).
    if !spooled {
        out.lxmf = Some(outcome);
    } else {
        // FT-net4 bug-2/7 (M4): сигналим node.rs эмитить контент-less
        // BackgroundMessageSpooled (FGS-нотиф пока свёрнуто). source_hash =
        // delivery-dest отправителя (для имени-lookup'а на нотиф-стороне).
        // `outcome.source_hash` — metadata (не SEC-5-strip'ается), цел при
        // verified=false; `lxmf` уже moved в `from_parsed`.
        out.spooled_sender = Some(outcome.source_hash);
    }
    out
}

/// R4b-integ: финализировать signed-LXMF, собранный по Resource-over-
/// Link. Тело уже Link- и Resource-decrypted `ResourceLinkContext`'ом —
/// это напрямую wire signed-LXMF (БЕЗ identity-encrypt'а, в отличие от
/// opportunistic-пути). Parse → source-lookup в PathTable → verify →
/// inbox_insert (+ttl). Зеркало verified-ветки [`handle_incoming_data`]
/// БЕЗ PROOF (Resource несёт собственный proof). `None` — не парсится.
/// `resource_rhash_hex` — MSGR-ATTACH-progress receiver-bar. `Some(hex)` ⇒
/// caller — Resource-completion-path (node.rs ~1979), сохраняем rhash в
/// outcome для UI-маппинга в `ResourceReceiveProgress`. `None` ⇒ secure-
/// session-app-path (RatchetAction::DecryptedApp), нет Resource.
pub fn ingest_link_lxmf(
    clock: Clock,
    raw_signed_lxmf: &[u8],
    table: &PathTable,
    store: Option<&min_store::Store>,
    me: &PrivateIdentity,
    background_delivery: bool,
    resource_rhash_hex: Option<String>,
) -> Option<LxmfOutcome> {
    // `GROUP-SIZE-CEILING-IS-SILENT`: сюда приходит груз, собранный
    // носителем — Resource поверх поднятого Link'а либо придержанное
    // входящее, уже склеенное из фрагментов. Оба заплатили за вход, поэтому
    // MLS-полям управления предлагаются потолки носителя, а не одиночного
    // пакета (`handle_incoming_data` остаётся на строгих).
    let lxmf = match min_lxmf::parse_carried(raw_signed_lxmf) {
        Ok(m) => m,
        Err(e) => {
            warn!(error = %e, "resource-lxmf parse failed");
            return None;
        }
    };
    // FT-net4 bug-2/7 (Resource-over-Link follow-up): true ⇒ verified DM ушёл
    // в sealed spool из-за locked-DEK (фон). Подавляет live-emit (drain
    // эмитит на unlock), node.rs шлёт `BackgroundMessageSpooled`. Зеркало
    // `handle_incoming_data` для Resource-over-Link крупных вложений.
    let mut spooled = false;
    // PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER: см. `handle_incoming_data` — ключ
    // дедупа один и тот же на обоих путях приёма.
    let msg_hash = min_identity::truncated_hash(raw_signed_lxmf);
    let mut duplicate = false;

    // source_hash = delivery-dest отправителя → прямой lookup в path_table.
    let source_pub: Option<PublicIdentity> = table
        .get(&lxmf.source_hash)
        .map(|entry| entry.public_identity.clone());
    // `INBOUND-VERIFIED-DOES-NOT-REQUIRE-PQ-BINDING`: зеркало
    // `handle_incoming_data` — самосогласованный core-only псевдоним проходит
    // `verify` без единого PQ-байта, поэтому привязка требуется отдельно.
    let verified = source_pub.as_ref().is_some_and(|pub_id| {
        pub_id.is_pq_bound() && min_lxmf::verify(&lxmf, pub_id, raw_signed_lxmf).is_ok()
    });

    // `A5-OPPORTUNISTIC-HOLD-LIMITS`, смежная половина: то же правило, что у
    // одиночного пакета (`handle_incoming_data`), третьей точкой входа.
    //
    // Link классический, и Resource по нему может прислать тот, чью подпись
    // проверить нечем: незнакомец либо пир, известный только по слим-визитке.
    // Здесь такое письмо доезжало наверх с телом, СРЕЗАННЫМ SEC-5, — то есть
    // пользователь видел пустой пузырь, а сообщение при этом было потеряно
    // навсегда. Правило одно на оба приёма: непроверяемая личность — повод
    // подтянуть бандл, а не принять сообщение наполовину.
    //
    // Проверенная подделка (привязанный отправитель, подпись не сошлась) сюда
    // НЕ попадает — её исход остаётся прежним (SEC-5-срез), иначе очередь
    // придержанных набивалась бы чужим мусором.
    if !verified && !source_pub.as_ref().is_some_and(|p| p.is_pq_bound()) {
        warn!(
            source = %hex::encode(lxmf.source_hash),
            known = source_pub.is_some(),
            "A5: Resource-over-Link от непроверяемого отправителя — \
             придержан до привязки"
        );
        let mut out = LxmfOutcome::from_parsed(lxmf, false);
        out.needs_bundle = true;
        out.resource_rhash_hex = resource_rhash_hex;
        return Some(out);
    }

    if verified {
        // MSGR-READ/REACT: meta-сообщения НЕ попадают в inbox (см.
        // handle_incoming_data — тот же скип-критерий).
        // MSGR-CHANNEL C-S2: channel-post тоже НЕ в inbox (roster-история,
        // не DM-thread). Persist channel-post = carry.
        let is_meta_msg =
            lxmf.content.is_empty() && lxmf.title.is_empty() && carries_meta_payload(&lxmf);
        let is_channel_post = lxmf.channel_id.is_some();
        if !is_meta_msg && !is_channel_post {
            if let Some(s) = store {
                let title: Option<&[u8]> = if lxmf.title.is_empty() {
                    None
                } else {
                    Some(lxmf.title.as_slice())
                };
                let received_at = clock.unix_ms_i64();
                // PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER: путь переведён с
                // `inbox_insert` + четыре сеттера на тот же атомарный
                // `inbox_insert_full`, что и opportunistic-ветка. Причина не в
                // красоте: дедуп решает UNIQUE-индекс НА ВСТАВКЕ, и при
                // ignored-INSERT'е сеттерам некуда было бы писать — они
                // молча уехали бы в чужую строку по `last_insert_rowid()`.
                // Заодно снимается класс «краш между insert и сеттером
                // оставил частичную строку» (PROD-STORE-TX), который в этой
                // ветке оставался единственным в проекте.
                let img = lxmf.image.as_ref();
                let f0 = lxmf.files.first();
                match s.inbox_insert_full(min_store::inbox::InboxInsertFull {
                    from_hash: lxmf.source_hash,
                    title,
                    content: &lxmf.content,
                    received_at_ms: received_at,
                    expires_at_ms: ttl_deadline(received_at, lxmf.ttl_secs),
                    reply_quote: lxmf.reply_quote.as_deref().map(|q| q.as_bytes()),
                    lxmf_timestamp_f64: Some(lxmf.timestamp),
                    image_bytes: img.map(|(_, b)| b.as_slice()),
                    image_type: img.map(|(t, _)| t.as_str()),
                    file_name: f0.map(|(n, _)| n.as_bytes()),
                    file_bytes: f0.map(|(_, b)| b.as_slice()),
                    msg_hash: Some(&msg_hash),
                }) {
                    Ok(Some(_inbox_id)) => {}
                    // Копия уже в inbox'е (прямая доставка + офлайн-конверт с
                    // ноды поверх неё). Подтверждение приёма всё равно уходит
                    // выше по стеку — см. `ingest_secure_app_body`.
                    Ok(None) => {
                        duplicate = true;
                        tracing::debug!(
                            msg_hash = %hex::encode(msg_hash),
                            "дубль входящего 1-1 (link/resource) — строки не добавляем",
                        );
                    }
                    // FT-net4 bug-2/7 (Resource-over-Link follow-up): Err(Locked)
                    // (фон, DEK свёрнут) + toggle ON ⇒ в sealed spool вместо
                    // drop. `SpoolRecord` v2 несёт крупное вложение (image/file)
                    // ⇒ drain восстановит на unlock. Зеркало `handle_incoming_
                    // data`: group-meta (kp/welcome/commit/...) НЕ спулим —
                    // `handle_incoming_group_meta` (node.rs) обрабатывает MLS-
                    // handshake на возвращённом `lxmf` независимо от inbox, а
                    // empty-content спул дал бы фантомную нотиф+пустую строку.
                    Err(e) => {
                        if carries_group_meta(&lxmf) {
                            warn!(error = %e,
                                "resource-lxmf inbox_insert Locked для group-meta \
                                 — drop (group-meta handler обрабатывает отдельно)");
                        } else {
                            spooled = spool_locked_inbound(
                                s,
                                &e,
                                me,
                                background_delivery,
                                &lxmf,
                                received_at,
                                msg_hash,
                            );
                        }
                    }
                }
            }
        }
    }

    // SEC-5: при verified=false plaintext-content наверх НЕ уходит.
    let mut outcome = LxmfOutcome::from_parsed(lxmf, verified);
    // `resource_rhash_hex` — wire-метка пути, не plaintext-content, поэтому
    // НЕ обнуляем при verified=false (она нужна и unverified UI'у для
    // удаления placeholder'а прогресс-бара).
    outcome.resource_rhash_hex = resource_rhash_hex;
    outcome.duplicate = duplicate;
    // `UX-D-3-resource-via-relay`: у одиночного пакета флаг берётся из
    // `data.hops` — числа хопов, которые прошёл ИМЕННО этот пакет. У груза,
    // собранного Resource'ом, такого числа нет вовсе: хопы стоят на пакетах
    // Link'а, а собранное тело их не наследует. Поэтому крупное вложение,
    // приехавшее ровно тем же маршрутом, что и текст, иконку «через релей»
    // не получало — не потому, что маршрут другой, а потому, что мерить было
    // нечем.
    //
    // Тот же вопрос («шло ли через чужие узлы») здесь отвечает расстояние до
    // отправителя из path-table: оно записано из `hops` его announce. Это
    // ОЦЕНКА длины маршрута, а не сам маршрут: запись живёт своей жизнью и
    // может обновиться после того, как Link уже поднят. Обновление на более
    // короткий путь при релейном Link'е даёт ложный минус — безопасно (иконки
    // не будет там, где она была бы уместна); обновление на более длинный при
    // прямом Link'е даёт ложный плюс, и он противоречит правилу ниже. Лечится
    // это только запоминанием `hops` на момент establish'а; отдельной строкой
    // это не заведено, потому что случай редкий, а цена — состояние на Link.
    //
    // Пути не знаем (`None`) — оставляем `false`: иконка обязана означать
    // «точно через релей», а не «возможно».
    outcome.via_relay = crate::link_budget::hops_to(&outcome.source_hash, Some(table), store)
        .is_some_and(|h| h > 0);
    // FT-net4 bug-2/7: ушло в spool (locked, фон) ⇒ сигналим node.rs НЕ эмитить
    // LxmfReceived сейчас (drain эмитит на unlock), а отправить контент-less
    // `BackgroundMessageSpooled`. spool возможен только в verified-ветке ⇒
    // `source_hash` достоверен.
    if spooled {
        outcome.spooled_sender = Some(outcome.source_hash);
    }
    Some(outcome)
}

/// G7: исход обработки входящего DataPacket-over-Link. Сейчас единственная
/// «наверх» причина — успешный LINK_IDENTIFY (caller emit'ит
/// `NodeEvent::LinkIdentified`). Остальные context-arms тихие (только меняют
/// registry-состояние через `note_inbound`/`close`).
// `Eq` снят вместе с появлением `request`: у REQUEST'а есть `time` (f64
// отправителя, `Link.py:490`), а `f64` не `Eq` — сравнивать исходы по-прежнему
// можно, но только через `PartialEq`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LinkDataOutcome {
    /// `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: пакет погашен потому, что живой
    /// сессии с таким `link_id` нет (чужой либо истёкший Link). Строка лога
    /// на этой ветке была, числа не было.
    ///
    /// Флаг, а не счёт на месте: см. [`crate::events::DataOutcome::
    /// not_our_destination`] — та же причина (сигнатура обработчика).
    pub no_live_link: bool,
    /// `PKT-F13-channel-unwired`: пакет по живому Link'у, чей context не
    /// разбирает ни один арм, — байт указан.
    ///
    /// Запись строки говорит «пакет провалился бы в catch-all», и это было
    /// ПРЕДСКАЗАНИЕ: на ветке стоял `tracing::debug!` и больше ничего, то
    /// есть ни один прогон не мог ни подтвердить его, ни опровергнуть.
    /// Флаг делает предсказание измеримым, ничего не меняя в маршрутизации:
    /// подключение `min-channel` — отдельная работа, и подделывать её здесь
    /// нечем и незачем.
    ///
    /// Тот же приём, что у [`Self::no_live_link`] и
    /// `RELAY-DOES-NOT-CHECK-MTU`: сначала вынести в наблюдаемое, потом
    /// решать, что с этим делать.
    pub unknown_context: Option<u8>,
    /// G7: initiator успешно идентифицировался по LINK_IDENTIFY proof'у
    /// (signature над `link_id ‖ pubkey64` валидна). pubkey64 = X25519_pub(32)
    /// ‖ Ed25519_pub(32) — mirror RNS `Identity.get_public_key()`.
    pub identified: Option<([u8; 16], [u8; 64])>,
    /// Rule E of `LINK-PQ-UPGRADE` (§5.4): an upload on this Link was denied
    /// the `allow_unstamped` exception because its classically bound core is a
    /// configured peer's. Counted as `link_identify_peer_core_classic`.
    pub peer_core_classic_withheld: bool,
    /// RNS-2: responder получил keepalive-probe (`0xFF`) — caller должен
    /// отправить echo-reply (`build_keepalive_reply_packet`) обратно
    /// initiator'у. Mirror `Link.py:1149-1153`.
    pub keepalive_reply: Option<[u8; 16]>,
    /// A-S4c2-link-reuse: peer закрыл Link (LINKCLOSE, proof сошёлся) —
    /// сессия уже выселена из LinkRegistry; caller синхронизирует
    /// зависимые state'ы (`RatchetRegistry::on_link_closed`).
    pub closed_link_id: Option<[u8; 16]>,
    /// ANNOUNCE-A3b + `SIM-FIND-13-S4`: пир просит часть PQ-бандла —
    /// `(link_id, запрос: адрес, какая часть, вызов)`. Адрес НЕ проверен на «наш»
    /// намеренно: узел держит несколько destination'ов, и решать, чей бандл он
    /// вправе выдать, должен слой, который эти destination'ы знает (node_loop),
    /// а не декодер пакета.
    pub pq_bundle_request: Option<([u8; 16], min_ratchet::pq_bundle::PqBundleRequest)>,
    /// TASK-170 §3.0: the asked node is past this node's share —
    /// `(link_id, seconds to the end of its window)`. Whether the Link is one
    /// of this node's pulls or questions is the node loop's to decide.
    pub pq_bundle_busy: Option<([u8; 16], u16)>,
    /// `PKT-F10d` **G1**: пришёл REQUEST по установленному Link'у —
    /// `(link_id, request_id, запрос)`. Реестра `path_hash → handler` нет:
    /// caller ровно один — propagation-синк.
    ///
    /// `request_id` считается ЗДЕСЬ, по расшифрованным байтам
    /// (`truncated_hash(plain)`), — ровно так же, как его посчитал
    /// отправитель над теми же байтами (`Link.py:492-497`). Считать его у
    /// вызывающего значило бы отдать наружу plaintext лишь ради хеша.
    ///
    /// Путь (`path_hash`) НЕ проверен намеренно: какие пути обслуживает узел,
    /// знает `node_loop` (у него destination'ы и конфиг), а не декодер пакета —
    /// та же граница, что у [`Self::pq_bundle_request`].
    pub request: Option<(
        [u8; 16],
        [u8; min_packet::request::TRUNCATED_HASH_LEN],
        min_packet::request::Request,
    )>,
    /// `PKT-F10d` **G1**: пришёл RESPONSE — `(link_id, ответ)`. Сверять
    /// `request_id` с ожидаемым обязан `node_loop`: реестр незакрытых запросов
    /// (вместе с их таймаутом) живёт у него.
    pub response: Option<([u8; 16], min_packet::request::Response)>,
    /// `PKT-F10b` + `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF` (**нода**):
    /// исход заливки по этому Link'у, который надо назвать заливающему. Пакет
    /// собирает и шлёт `node_loop`
    /// (`crate::propagation::build_upload_verdict_packet`).
    pub upload_verdict_out: Option<([u8; 16], crate::propagation::UploadVerdict)>,
    /// То же, но (**клиент**): нода вынесла вердикт по НАШЕЙ заливке на этом
    /// Link'е. Отдельное поле от [`Self::upload_verdict_out`]: одно значит «мы
    /// ответили», другое — «ответили нам», и на одном Link'е обе стороны в
    /// принципе возможны.
    ///
    /// Оба поля раньше несли только отказ, потому что успех был молчаливым.
    pub upload_verdict_in: Option<([u8; 16], crate::propagation::UploadVerdict)>,
    /// `PROP-PEER-SYNC-INSTRUMENT` (**нода**): link-пакет нёс конверт, и
    /// нода его разобрала — исход приёма для счётчиков. Отдельно от
    /// [`Self::upload_verdict_out`]: вердикт склеивает `Stored` и `Duplicate`
    /// в один `Accepted`, а прибору нужны оба.
    pub propagation_ingest: Option<crate::propagation::IngestOutcome>,
    /// TASK-170 §3.3: a pair ack arrived on this Link; see
    /// [`crate::events::DataOutcome::pair_ack`].
    pub pair_ack: Option<Vec<u8>>,
    /// TASK-170 §7.3: the Link a frame opened on — its peer was heard live.
    pub opened: Option<[u8; 16]>,
}

/// Расшифровать входящий DataPacket-over-Link и диспатчнуть по context.
pub fn handle_incoming_link_data(
    clock: Clock,
    data: &DataPacket,
    registry: &mut LinkRegistry,
    store: Option<&min_store::Store>,
    nonce_tracker: &mut NonceTracker,
    now_ms: i64,
    gate: &crate::propagation::PropagationGate,
) -> LinkDataOutcome {
    let Some(link_id) = data.target.as_link().copied() else {
        tracing::debug!("DataPacket-over-Link: пакет адресован destination'у, а не линку — игнор");
        return LinkDataOutcome::default();
    };
    let Some(key) = registry.derived_key(&link_id) else {
        tracing::debug!(
            link_id = %hex::encode(link_id),
            "DataPacket-over-Link: нет live link (чужой или истёкший), игнор"
        );
        return LinkDataOutcome {
            no_live_link: true,
            ..Default::default()
        };
    };
    // S4 (WIRE-CRYPTO-2): non-Resource Link-data расшифровывается через
    // `open_link` (XChaCha20-Poly1305). `expected_dir` = наш rx_dir
    // (anti-reflection): отражённый назад наш же пакет несёт наш tx_dir →
    // AEAD-тег не сойдётся. key=64B base из registry (HKDF→32B внутри open_link).
    let Some(expected_dir) = registry.get(&link_id).map(|s| s.role.rx_dir()) else {
        return LinkDataOutcome::default();
    };
    // S4 replay ДО decrypt: nonce_id из 24B AEAD-nonce (заменяет trailing-HMAC;
    // тег теперь 16B). Captured-replay даёт тот же nonce → drop без decrypt.
    let Some(nonce24) = min_crypto::link_nonce_of(&data.encrypted_token) else {
        warn!("link data слишком короткий для AEAD-nonce, drop");
        return LinkDataOutcome::default();
    };
    let mut nonce_id = [0u8; 32];
    nonce_id[..24].copy_from_slice(&nonce24);
    if nonce_tracker.is_replay(&nonce_id, now_ms) {
        warn!(link_id = %hex::encode(link_id), "replay detected on link-data, drop");
        return LinkDataOutcome::default();
    }
    let (_flags, plain) =
        match min_crypto::open_link(&key, &link_id, expected_dir, &data.encrypted_token) {
            Ok(v) => v,
            Err(e) => {
                warn!(error = ?e, "open link data failed");
                return LinkDataOutcome::default();
            }
        };
    // TASK-197: the nonce is spent only by a packet that opened.
    nonce_tracker.record(nonce_id, now_ms);

    let now = clock.now();
    let mut outcome = LinkDataOutcome {
        opened: Some(link_id),
        ..LinkDataOutcome::default()
    };

    // `LINK-PQ-UPGRADE` §3.2 item 2: anything but Link control and the
    // upgrade's own context is payload, and an `ANNOUNCE` is not admitted
    // after it.
    if !matches!(
        data.context,
        min_packet::CONTEXT_KEEPALIVE
            | min_packet::CONTEXT_LINKCLOSE
            | min_packet::LRRTT_CONTEXT
            | min_ratchet::link_upgrade::CONTEXT_LINK_PQ_UPGRADE
    ) {
        registry.note_payload(&link_id);
    }

    match data.context {
        min_packet::CONTEXT_KEEPALIVE => {
            // RNS-2, mirror Link.py:974 + 1149-1153:
            // - responder + probe 0xFF → refresh + echo-reply 0xFE;
            // - reply 0xFE (любая роль) → refresh, без echo;
            // - initiator + probe 0xFF → игнор БЕЗ refresh (исключение
            //   в Link.py::receive — чужой probe не признак живости peer'а).
            let role = registry.get(&link_id).map(|s| s.role);
            match (role, plain.as_slice()) {
                (Some(link_state::LinkRole::Responder), [link_state::KEEPALIVE_PROBE]) => {
                    registry.note_inbound(&link_id, now);
                    outcome.keepalive_reply = Some(link_id);
                    tracing::debug!(
                        link_id = %hex::encode(link_id),
                        "KEEPALIVE probe received — echo reply"
                    );
                }
                (Some(_), [link_state::KEEPALIVE_REPLY]) => {
                    registry.note_inbound(&link_id, now);
                    tracing::debug!(
                        link_id = %hex::encode(link_id),
                        "KEEPALIVE reply received"
                    );
                }
                (Some(link_state::LinkRole::Initiator), [link_state::KEEPALIVE_PROBE]) => {
                    tracing::debug!(
                        link_id = %hex::encode(link_id),
                        "KEEPALIVE probe на initiator-стороне, игнор"
                    );
                }
                _ => {
                    tracing::warn!(
                        link_id = %hex::encode(link_id),
                        "KEEPALIVE с неверным payload (ожидался 0xFF/0xFE), игнор"
                    );
                }
            }
        }
        min_packet::CONTEXT_LINKCLOSE => {
            if plain.as_slice() != link_id.as_slice() {
                tracing::warn!(
                    link_id = %hex::encode(link_id),
                    "LINKCLOSE с неверным payload (proof не совпал с link_id), игнор"
                );
                return outcome;
            }
            registry.close(&link_id);
            outcome.closed_link_id = Some(link_id);
            info!(link_id = %hex::encode(link_id), "Link torn down by peer (LINKCLOSE)");
        }
        min_packet::request::REQUEST_CONTEXT => {
            // `PKT-F10d` G1: caller — propagation-синк. Реестр путей не заводится:
            // обслуживаемый путь ровно один, и решает про него `node_loop`,
            // который знает destination'ы узла и его конфиг.
            registry.note_inbound(&link_id, now);
            match min_packet::request::Request::unpack(&plain) {
                Ok(req) => {
                    tracing::debug!(
                        link_id = %hex::encode(link_id),
                        path_hash = %hex::encode(req.path_hash),
                        data_len = req.data.as_ref().map_or(0, |d| d.len()),
                        time_s = req.time_s,
                        "REQUEST received → node_loop"
                    );
                    outcome.request =
                        Some((link_id, min_packet::request::truncated_hash(&plain), req));
                }
                Err(e) => {
                    warn!(
                        link_id = %hex::encode(link_id),
                        error = %e,
                        "REQUEST payload malformed, drop"
                    );
                }
            }
        }
        min_packet::request::RESPONSE_CONTEXT => {
            // `PKT-F10d` G1: реестр незакрытых запросов держит `node_loop`
            // (по одному на sync-Link), здесь только разбор.
            registry.note_inbound(&link_id, now);
            match min_packet::request::Response::unpack(&plain) {
                Ok(resp) => {
                    tracing::debug!(
                        link_id = %hex::encode(link_id),
                        request_id = %hex::encode(resp.request_id),
                        response_len = resp.response.as_ref().map_or(0, |r| r.len()),
                        "RESPONSE received → node_loop"
                    );
                    outcome.response = Some((link_id, resp));
                }
                Err(e) => {
                    warn!(
                        link_id = %hex::encode(link_id),
                        error = %e,
                        "RESPONSE payload malformed, drop"
                    );
                }
            }
        }
        min_packet::CONTEXT_PAIR_ACK => {
            // TASK-170 §3.3: matched against the outbound pairs by the node
            // loop, whoever sent it.
            registry.note_inbound(&link_id, now);
            outcome.pair_ack = Some(plain.to_vec());
        }
        min_packet::CONTEXT_PQ_BUNDLE_REQ => {
            // ANNOUNCE-A3b: «дай PQ-бандл вот этого адреса». Ответ строит
            // node_loop (нужны identity + destination'ы узла + Resource поверх
            // этого же Link'а) — здесь только разбор.
            registry.note_inbound(&link_id, now);
            // TASK-170 §3.0: the context also carries the "busy" answer,
            // told from a request by its first byte.
            if plain.first() == Some(&min_ratchet::pq_bundle::PQ_BUNDLE_BUSY_PREFIX) {
                match min_ratchet::pq_bundle::decode_bundle_busy(&plain) {
                    Ok(retry_after) => outcome.pq_bundle_busy = Some((link_id, retry_after)),
                    Err(e) => warn!(
                        link_id = %hex::encode(link_id),
                        error = %e,
                        "TASK-170: bundle busy answer malformed, drop"
                    ),
                }
            } else {
                match min_ratchet::pq_bundle::decode_split_bundle_request(&plain) {
                    Ok(request) => {
                        tracing::debug!(
                            link_id = %hex::encode(link_id),
                            wanted = %hex::encode(request.wanted),
                            part = ?request.want,
                            "A3b: PQ-bundle request received"
                        );
                        outcome.pq_bundle_request = Some((link_id, request));
                    }
                    Err(e) => {
                        warn!(
                            link_id = %hex::encode(link_id),
                            error = %e,
                            "A3b: PQ-bundle request malformed, drop"
                        );
                    }
                }
            }
        }
        min_packet::identify::LINKIDENTIFY_CONTEXT => {
            // G7: initiator подписал `link_id ‖ pubkey64` своим Ed25519,
            // мы валидируем и (при успехе) фиксируем pubkey64 в session.
            // Mirror `Link.py:1015-1024` `validate_request_proof`-аналога.
            registry.note_inbound(&link_id, now);
            match min_packet::identify::IdentifyProof::unpack(&plain) {
                Ok(proof) => match proof.verify(&link_id) {
                    // `LINK-PQ-UPGRADE` §5.4: the event follows the binding,
                    // and an upgrading or upgraded Link refuses it.
                    Ok(()) if registry.note_identified(&link_id, proof.pubkey64) => {
                        info!(
                            link_id = %hex::encode(link_id),
                            "Link IDENTIFY accepted (peer pubkey64 bound to session)"
                        );
                        outcome.identified = Some((link_id, proof.pubkey64));
                    }
                    Ok(()) => {
                        tracing::debug!(
                            link_id = %hex::encode(link_id),
                            "Link IDENTIFY not bound: the Link is upgrading or upgraded"
                        );
                    }
                    Err(e) => {
                        warn!(
                            link_id = %hex::encode(link_id),
                            error = %e,
                            "LINK_IDENTIFY verify failed, drop"
                        );
                    }
                },
                Err(e) => {
                    warn!(
                        link_id = %hex::encode(link_id),
                        error = %e,
                        "LINK_IDENTIFY payload malformed, drop"
                    );
                }
            }
        }
        min_packet::CONTEXT_NONE => {
            registry.note_inbound(&link_id, now);
            let kind = registry.get(&link_id).map(|s| s.target_kind);
            match kind {
                Some(link_state::LinkTargetKind::Propagation) => {
                    // Кто заливает — знает только реестр сессий: `LINKIDENTIFY`
                    // по этому же Link'у мог назвать ключ загружающего.
                    let (policy, withheld) = gate.for_link_uploader(
                        registry.verified_identity(&link_id),
                        registry.classic_peer_core(&link_id),
                    );
                    outcome.peer_core_classic_withheld = withheld;
                    let (ingest, verdict) = handle_propagation_data(
                        &plain,
                        store,
                        now_ms,
                        policy,
                        &mut gate.stamp_work(),
                    );
                    outcome.propagation_ingest = ingest;
                    outcome.upload_verdict_out = verdict.map(|verdict| (link_id, verdict));
                }
                _ => {
                    // SEC-7: plaintext payload не в release-логи (≥INFO).
                    tracing::debug!(
                        link_id = %hex::encode(link_id),
                        text_len = plain.len(),
                        "data over link"
                    );
                }
            }
        }
        crate::propagation::PROPAGATION_VERDICT_CONTEXT => {
            // `PKT-F10b-UPLOAD-REJECT-SILENT` + `PROP-UPLOAD-DELIVERED-ON-
            // TRANSPORT-PROOF` (клиентская половина): нода назвала исход нашей
            // заливки. Mirror `LXMRouter.propagation_transfer_signalling_packet`
            // (`LXMRouter.py:2498-2511`). Решение по строке очереди принимает
            // `node_loop` — здесь только разбор.
            registry.note_inbound(&link_id, now);
            match crate::propagation::decode_upload_verdict(&plain) {
                Some(verdict) => {
                    match verdict {
                        crate::propagation::UploadVerdict::Accepted => info!(
                            link_id = %hex::encode(link_id),
                            "propagation-нода приняла нашу заливку на хранение"
                        ),
                        crate::propagation::UploadVerdict::Rejected(reject) => warn!(
                            link_id = %hex::encode(link_id),
                            code = format!("0x{:02X}", reject.to_byte()),
                            "propagation-нода отвергла нашу заливку"
                        ),
                    }
                    outcome.upload_verdict_in = Some((link_id, verdict));
                }
                None => warn!(
                    link_id = %hex::encode(link_id),
                    len = plain.len(),
                    "upload-verdict с неразобранным телом, игнор"
                ),
            }
        }
        min_packet::LRRTT_CONTEXT => {
            // RNS-C2-S3b: peer (initiator) прислал измеренный handshake-RTT
            // (`Link.py:440`). Decode → сохранить в сессии (питает Resource-
            // ретрансмиссию). bad-decode = ignore + keep-link: пакет дешифрован
            // (AEAD-аутентичен), но payload кривой ⇒ только дропаем значение,
            // линк живёт (note_inbound уже освежил keepalive).
            registry.note_inbound(&link_id, now);
            match min_packet::decode_rtt(&plain) {
                Ok(rtt) if rtt.is_finite() && rtt >= 0.0 => {
                    registry.note_rtt(&link_id, rtt);
                    tracing::debug!(
                        link_id = %hex::encode(link_id),
                        rtt_s = rtt,
                        "LRRTT received — link RTT recorded"
                    );
                }
                Ok(bad) => {
                    tracing::debug!(
                        link_id = %hex::encode(link_id),
                        rtt_s = bad,
                        "LRRTT с невалидным RTT (neg/nan/inf), ignore + keep-link"
                    );
                }
                Err(e) => {
                    tracing::debug!(
                        link_id = %hex::encode(link_id),
                        error = %e,
                        "LRRTT decode failed, ignore + keep-link"
                    );
                }
            }
        }
        other => {
            registry.note_inbound(&link_id, now);
            outcome.unknown_context = Some(other);
            tracing::debug!(
                link_id = %hex::encode(link_id),
                context = format!("0x{:02x}", other),
                "DataPacket-over-Link с неизвестным context, refresh keepalive и ignore"
            );
        }
    }
    outcome
}

/// Link-propagation push после link-layer decrypt'а. **C-S2 SEC-3:**
/// plaintext разбирается как outer-заголовок конверта:
/// - разобрался (`0xC0 || ver=3|4`) → ingest opaque БЕЗ parse'а LXMF
///   (нода не должна видеть content даже через Link-путь);
/// - `0xC0`, но не конверт → legacy plain-batch либо сожжённая версия, drop;
/// - иначе → неизвестный dispatch, drop.
///
/// **Оплата (`PKT-F10b`) проверяется внутри `ingest_propagation_envelope`** —
/// по байтам конверта, без расшифровки. `policy` приносит сюда решение
/// «этот загружающий уже впущен оператором», потому что знает его только
/// вызывающий: имя доказывается `LINKIDENTIFY` по тому же Link'у.
///
/// Возвращает `(исход приёма, что назвать заливающему)`. Пакет строит
/// `node_loop` — у него transport и роль сессии, а у этой функции нет ни того,
/// ни другого. Вердикт `None` = отвечать нечего (не наша заливка либо сбой
/// хранилища, который клиент обязан прочитать как «повтори», а не как исход).
/// Исход `None` = до `ingest_propagation_envelope` дело не дошло
/// (`PROP-PEER-SYNC-INSTRUMENT`: считаются только разобранные конверты).
fn handle_propagation_data(
    plain: &[u8],
    store: Option<&min_store::Store>,
    now_ms: i64,
    policy: crate::propagation::IngestPolicy,
    work: &mut crate::propagation::StampWorkBudget,
) -> (
    Option<crate::propagation::IngestOutcome>,
    Option<crate::propagation::UploadVerdict>,
) {
    let Some(store) = store else {
        warn!("propagation link-data без store — drop");
        return (None, None);
    };
    let prefix_match = matches!(
        plain.first(),
        Some(&min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX)
    );
    if min_crypto::propagation::parse_envelope_outer(plain).is_ok() {
        let outcome =
            crate::propagation::ingest_propagation_envelope(store, plain, now_ms, policy, work);
        tracing::debug!(?outcome, "Link-propagation envelope ingested (opaque)");
        (Some(outcome), outcome.verdict())
    } else if prefix_match {
        warn!("Link-propagation: 0xC0 не разобрался как конверт (legacy batch / сожжённый ver) — drop");
        // Байты пришли по Link'у, значит отвечать ЕСТЬ куда: это заливка,
        // просто негодная. Молчание здесь было бы тем же дефектом, что и на
        // неоплаченном конверте.
        (
            None,
            Some(crate::propagation::UploadVerdict::Rejected(
                crate::propagation::UploadReject::InvalidData,
            )),
        )
    } else {
        warn!("Link-propagation: неизвестный dispatch-префикс, drop");
        // А это уже не заливка вовсе — отвечать «твой конверт негоден» на
        // чужой протокол значило бы утверждать про байты то, чего мы не знаем.
        (None, None)
    }
}

/// Responder-side LR handler: проверить адресацию, derive session key, подписать LP,
/// зарегистрировать сессию, отослать LP инициатору точечно (`transport.send_to`).
///
/// `Some(LinkOutcome)` — link зарегистрирован (даже если LP send_to упал —
/// local state считает link активным, watchdog поймает несовпадение).
/// `None` — LR не к нашему destination, пропущен.
#[allow(clippy::too_many_arguments)]
pub async fn handle_incoming_link_request<T: Transport>(
    clock: Clock,
    lr: &LinkRequest,
    me: &PrivateIdentity,
    my_lxmf_dest: &Destination,
    my_propagation_dest: Option<&Destination>,
    transport: &T,
    from: TransportAddr,
    link_registry: &mut LinkRegistry,
) -> Option<LinkOutcome> {
    handle_incoming_link_request_for(
        clock,
        lr,
        me,
        my_lxmf_dest,
        my_propagation_dest,
        None,
        transport,
        from,
        link_registry,
    )
    .await
}

/// [`handle_incoming_link_request`] that may also answer for a hosted channel:
/// `channel_key` is the key of the `min.channel` address `lr` names, when this
/// node hosts it (`CHANNEL-S1`).
#[allow(clippy::too_many_arguments)]
pub async fn handle_incoming_link_request_for<T: Transport>(
    clock: Clock,
    lr: &LinkRequest,
    me: &PrivateIdentity,
    my_lxmf_dest: &Destination,
    my_propagation_dest: Option<&Destination>,
    channel_key: Option<&PrivateIdentity>,
    transport: &T,
    from: TransportAddr,
    link_registry: &mut LinkRegistry,
) -> Option<LinkOutcome> {
    // Шаг 4.5 Phase 2b: LR может быть к delivery- или propagation-destination
    // (один identity-keypair, разные name_hash). Тегируем сессию для dispatch
    // link-data. Тот же `me` для DH/подписи LP — RNS допускает несколько
    // destination'ов на одну identity.
    // `CHANNEL-S1`: a hosted channel answers with its own key; the caller
    // passes it only for a channel address of this node.
    let (target_kind, me) = if lr.destination_hash == my_lxmf_dest.hash {
        (link_state::LinkTargetKind::Delivery, me)
    } else if my_propagation_dest.is_some_and(|d| d.hash == lr.destination_hash) {
        (link_state::LinkTargetKind::Propagation, me)
    } else if let Some(channel_key) = channel_key {
        (
            link_state::LinkTargetKind::Channel {
                dest: lr.destination_hash,
            },
            channel_key,
        )
    } else {
        tracing::debug!(
            target_hash = %hex::encode(lr.destination_hash),
            my_hash = %hex::encode(my_lxmf_dest.hash),
            "LR не к нашему destination, игнор"
        );
        return None;
    };

    let link_id = compute_link_id(lr);

    // SIM-FIND-4: дубликат LR (flood в петлевой топологии даёт ≥2 копии) НЕ
    // должен ре-ключить сессию — initiator уже закоммитился на ключ из первого
    // LP, свежий ephemeral = перманентная дивергенция ключей. Идемпотентность:
    // ре-шлём сохранённый байт-идентичный LP (заодно лечит потерянный LP).
    if let Some(existing) = link_registry.get(&link_id) {
        if let Some(lp_wire) = existing.responder_lp_wire.clone() {
            tracing::debug!(
                link_id = %hex::encode(link_id),
                peer = ?from,
                "duplicate LR — re-sending stored LP (idempotent)"
            );
            if let Err(e) = transport.send_to(from, lp_wire).await {
                warn!(error = %e, peer = ?from, "duplicate-LR LP re-send failed");
            }
        } else {
            // Сессия с этим link_id есть, но мы initiator (LP не хранили) —
            // коллизия невозможна by construction (link_id = hash полей LR
            // инициатора); дубль просто дропаем.
            tracing::debug!(
                link_id = %hex::encode(link_id),
                peer = ?from,
                "duplicate LR for non-responder session — drop"
            );
        }
        return None;
    }

    let my_ephemeral = PrivateIdentity::generate();
    let my_x25519_pub = my_ephemeral.public().encryption_pub_bytes();
    let my_long_term_ed25519_pub = me.public().sign_pub_bytes();

    let shared = my_ephemeral.diffie_hellman(&lr.initiator_x25519_pub);
    // SEC-4: key-material обёрнут на месте вычисления — zeroize при любом
    // выходе из функции (включая early-return ниже).
    let derived_key: Zeroizing<[u8; 64]> =
        Zeroizing::new(min_crypto::derive_session_key(&shared, &link_id));

    let signalling = signalling_bytes(RNS_MTU, SIGNALLING_MODE);
    let signed = signed_data_for_proof(
        &link_id,
        &my_x25519_pub,
        &my_long_term_ed25519_pub,
        Some(&signalling),
    );
    let signature = me.sign(&signed);

    let lp = LinkProof {
        link_id,
        hops: 0,
        signature,
        responder_x25519_pub: my_x25519_pub,
        signalling: Some(signalling),
        responder_mlkem_ct: None,  // S6-A4b: PQ-leg wiring в Link-SM
        responder_mldsa_sig: None, // S8c-6: ML-DSA-proof только на PQ-Link (pq_link.rs)
    };

    let now = clock.now();
    let lp_wire = lp.to_bytes();
    let evicted = link_registry.insert(link_state::LinkSession {
        link_id,
        derived_key,
        role: link_state::LinkRole::Responder,
        target_kind,
        state: link_state::LinkState::Active,
        activated_at: now,
        last_inbound: now,
        last_keepalive_sent: None,
        awaiting_reply_since: None,
        verified_identity: None,
        rtt: None,
        responder_lp_wire: Some(lp_wire.clone()),
        source: Some(from),
        // `LINK-PQ-UPGRADE` §3.3: what an upgrade of this Link binds.
        pq: link_state::LinkPq {
            tb: Some(min_ratchet::link_upgrade::Tb::new(
                &link_id,
                &lr.destination_hash,
                &lr.initiator_x25519_pub,
                &lr.initiator_ed25519_pub,
                &my_x25519_pub,
            )),
            ..Default::default()
        },
    });

    // `LINK-COUNT-UNCAPPED`: срабатывание капа — это ОДНА строка на КАЖДЫЙ
    // чужой LR, то есть под флудом ~96 строк/с с двумя hex'ами в каждой.
    // Поэтому `debug`, а не `warn`: иначе ограниченная по памяти атака
    // превращалась бы в неограниченную по логу и диску. Наблюдаемость даёт
    // счётчик `responder_links_evicted` (он же уезжает в кампанию min-sim) —
    // прибор, а не строка в stderr, которую всё равно никто не читает.
    //
    // Вытесненному пиру мы НЕ шлём LINKCLOSE намеренно: teardown уходит
    // `broadcast`'ом (см. STALE-арм `node_loop`), то есть один чужой LR
    // порождал бы кадр ВСЕМ соседям — готовый усилитель. Пир узнаёт о смерти
    // Link'а своим watchdog'ом, ровно для этого тот и нужен.
    if let Some(ref v) = evicted {
        tracing::debug!(
            evicted_link_id = %hex::encode(v.link_id),
            new_link_id = %hex::encode(link_id),
            responder_links = link_registry.responder_len(),
            cap = link_state::MAX_RESPONDER_LINKS,
            "LINK-COUNT-UNCAPPED: потолок непрошеных Link-сессий — \
             неподтверждённая сессия вытеснена"
        );
    }

    // SEC-7: НЕ логируем материал session-ключа (даже preview).
    info!(
        link_id = %hex::encode(link_id),
        live_links = link_registry.len(),
        peer = ?from,
        "Link established (responder side) — sending LRPROOF to initiator"
    );

    if let Err(e) = transport.send_to(from, lp_wire).await {
        warn!(error = %e, peer = ?from, "LP send failed");
    }

    Some(LinkOutcome {
        link_id,
        role: LinkRole::Responder,
        evicted_link_id: evicted.map(|v| v.link_id),
    })
}

/// PROOF receipt: lookup в proof_index, verify, mark_delivered. Возвращает
/// `Some(ProofOutcome)` если PROOF был верифицирован и outbox-строка
/// помечена delivered; `None` — PROOF проигнорирован (неизвестный
/// packet_hash, verify-fail, нет identity в path-table и т.п.).
pub fn handle_incoming_proof(
    proof: &min_packet::ProofPacket,
    store: &min_store::Store,
    path_table: &PathTable,
) -> Option<ProofOutcome> {
    let outbox_id = match store.proof_lookup(proof.packet_hash) {
        Ok(Some(id)) => id,
        Ok(None) => {
            tracing::trace!(
                packet_hash = %hex::encode(proof.packet_hash),
                "PROOF для неизвестного packet_hash — игнор"
            );
            return None;
        }
        Err(e) => {
            tracing::warn!(error = %e, "proof_lookup failed");
            return None;
        }
    };

    let outbox = match store.outbox_get(outbox_id) {
        Ok(Some(o)) => o,
        Ok(None) => {
            tracing::warn!(
                outbox_id,
                "proof_index указывает на отсутствующий outbox row"
            );
            return None;
        }
        Err(e) => {
            tracing::warn!(error = %e, "outbox_get failed");
            return None;
        }
    };

    let entry = match path_table.get(&outbox.dest_hash) {
        Some(e) => e,
        None => {
            tracing::debug!(
                dest = %hex::encode(outbox.dest_hash),
                outbox_id,
                "нет identity в path-table для verify PROOF — игнор"
            );
            return None;
        }
    };

    if !proof.verify(&entry.public_identity) {
        tracing::warn!(
            dest = %hex::encode(outbox.dest_hash),
            outbox_id,
            kind = ?proof.kind,
            "PROOF signature invalid"
        );
        return None;
    }

    let store_kind = match proof.kind {
        min_packet::ProofKind::Packet => min_store::outbox::ProofKind::Packet,
        min_packet::ProofKind::Lxmf => min_store::outbox::ProofKind::Lxmf,
    };
    match store.outbox_mark_delivered(outbox_id, store_kind) {
        Ok(()) => {
            tracing::info!(
                outbox_id,
                kind = ?proof.kind,
                dest = %hex::encode(outbox.dest_hash),
                "PROOF verified → outbox marked delivered"
            );
            Some(ProofOutcome {
                send_id: outbox.send_id,
                kind: proof.kind,
            })
        }
        Err(e) => {
            tracing::warn!(error = %e, outbox_id, "outbox_mark_delivered failed");
            None
        }
    }
}

/// Гейт для тестов, которые про диспетчеризацию, а не про оплату входа:
/// нода БЕЗ анти-спама (`enforce_stamps = false`) — валидная прод-конфигурация,
/// а не тестовая лазейка. Сам `PKT-F10b` проверяется отдельно
/// (`crate::propagation::ingest_policy_tests`, `tests/propagation_stamp.rs`).
#[cfg(test)]
pub(crate) fn no_stamp_gate() -> crate::propagation::PropagationGate {
    crate::propagation::PropagationGate::from_config(&crate::config::PropagationConfig {
        enforce_stamps: false,
        ..Default::default()
    })
}

/// Test helper (TASK-170 §8): a single packet opens only under an inbound
/// pair, so a test that feeds `plaintext` from `sender` gets it sealed under
/// a pair `recipient` holds from `sender`, together with that registry.
/// Random bytes in the layout of the retired classic envelope around a
/// `body_len`-byte body: `eph(32) || suite(1) || nonce(24) || ct || tag(16)`.
#[cfg(test)]
pub(crate) fn classic_shaped(body_len: usize) -> Vec<u8> {
    let mut token = vec![0u8; 32 + 1 + 24 + body_len + 16];
    use rand::Rng;
    rand::rng().fill_bytes(&mut token);
    token[32] = min_crypto::suite::CryptoSuite::XChaChaPqHybrid.tag();
    token
}

#[cfg(test)]
pub(crate) fn under_test_pair(
    recipient: &PrivateIdentity,
    recipient_lxmf: [u8; ADDRESS_LEN],
    sender: [u8; ADDRESS_LEN],
    plaintext: &[u8],
) -> (DataPacket, PairRegistry) {
    use min_ratchet::pair_registry::{InboundPair, SenderTrust};
    let seed = [0x7Eu8; min_crypto::pair_envelope::PAIR_SEED_LEN];
    let mut registry = PairRegistry::default();
    registry.accept_inbound(
        InboundPair {
            sender,
            seed: Zeroizing::new(seed),
            established_at: 0,
            expires_at: u64::MAX,
            trust: SenderTrust::Contact,
            last_used: 0,
        },
        0,
    );
    let token = min_crypto::pair_envelope::seal(&recipient.public(), &seed, plaintext);
    (
        DataPacket::new(recipient_lxmf, token, min_packet::CONTEXT_NONE),
        registry,
    )
}

#[cfg(test)]
// Печать здесь — справка об ИСПОЛНЕНИИ (оба показания на обоих
// носителях, ДО и ПОСЛЕ), а не отладочный след в библиотеке.
// Workspace-линт `print_stdout` снят адресно на этот модуль — тот же
// приём, что в `config.rs` и `stamp.rs`.
#[allow(clippy::print_stdout)]
mod drop_unverified_slot_tests {
    //! `GROUP-FABRICATED-IN-OWNERS-NAME` §5.6, поправка третьего раунда
    //! опровергателя.
    //!
    //! Документ обосновывает безопасность снятия слота фразой «проверенную
    //! (hybrid) строку метод не удаляет никогда — условие стоит в самом SQL».
    //! Про `known_dest_forget_unverified` это правда; про `PathTable::remove`
    //! — нет, это безусловный `HashMap::remove`. У опровергателя это чтение
    //! двух функций, не прогон; здесь оно становится прогоном.
    //!
    //! **Пред-регистрация обоих исходов.** Печатаются оба показания, а не
    //! вердикт:
    //!
    //! | засеяно | строка после | путь после |
    //! |---|---|---|
    //! | hybrid (`HYBRID_PUBLIC_LEN` = 2016 Б) | осталась | остался |
    //! | core-only (`CORE_PUBLIC_LEN` = 64 Б) | снята | снят |
    //!
    //! **Справка об исполнении.** Обе руки читают состояние ДО и ПОСЛЕ, на
    //! обоих носителях: 2 носителя × 2 момента × 2 руки = 8 показаний, и ни
    //! одно из них не «не упало». Рука core-only — не «для полноты»: без неё
    //! лечение «никогда ничего не снимать» прошло бы руку hybrid целиком.

    use super::*;
    use min_identity::{CORE_PUBLIC_LEN, HYBRID_PUBLIC_LEN};
    use min_store::known_dest::KnownDest;

    /// Сцена: строка `known_destinations` плюс запись `PathTable` на один и
    /// тот же адрес. `verified` выбирает ширину `identity_pub`.
    fn scene(verified: bool) -> (min_store::Store, PathTable, [u8; ADDRESS_LEN]) {
        let peer = PrivateIdentity::generate();
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"])
            .expect("lxmf dest")
            .hash;
        let identity_pub = if verified {
            peer.public().stored_bytes()
        } else {
            peer.public().to_bytes().to_vec()
        };
        assert_eq!(
            identity_pub.len(),
            if verified {
                HYBRID_PUBLIC_LEN
            } else {
                CORE_PUBLIC_LEN
            },
            "сцена не собралась: засеяна запись не той проверенности",
        );

        let store = min_store::Store::open_in_memory().expect("store");
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: dest,
                identity_pub: identity_pub.clone(),
                next_hop: Some([0x11; ADDRESS_LEN]),
                hops: 1,
                last_seen_ms: 1_000,
                prekey: None,
            })
            .expect("known_dest_upsert");

        let mut table = PathTable::new();
        table.seed(
            dest,
            min_path::PathEntry {
                public_identity: PublicIdentity::from_stored_bytes(&identity_pub)
                    .expect("stored bytes round-trip"),
                hops: 1,
                transport_id: Some([0x11; ADDRESS_LEN]),
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
        (store, table, dest)
    }

    fn row_len(store: &min_store::Store, dest: [u8; ADDRESS_LEN]) -> Option<usize> {
        store
            .known_dest_get(dest)
            .expect("known_dest_get")
            .map(|kd| kd.identity_pub.len())
    }

    #[test]
    fn an_unverified_slot_is_dropped_from_both_carriers() {
        let (store, mut table, dest) = scene(false);
        let before = (row_len(&store, dest), table.get(&dest).is_some());
        let verdict = drop_unverified_slot(&store, &mut table, dest);
        let after = (row_len(&store, dest), table.get(&dest).is_some());
        println!("core-only: before={before:?} verdict={verdict:?} after={after:?}");

        assert_eq!(
            before,
            (Some(CORE_PUBLIC_LEN), true),
            "сцена не собралась: непроверенной записи нет на одном из носителей",
        );
        assert_eq!(verdict, (true, true));
        assert_eq!(after, (None, false), "непроверенный слот пережил снятие");
    }

    #[test]
    fn a_verified_slot_keeps_both_its_row_and_its_path() {
        let (store, mut table, dest) = scene(true);
        let before = (row_len(&store, dest), table.get(&dest).is_some());
        let verdict = drop_unverified_slot(&store, &mut table, dest);
        let after = (row_len(&store, dest), table.get(&dest).is_some());
        println!("hybrid: before={before:?} verdict={verdict:?} after={after:?}");

        assert_eq!(
            before,
            (Some(HYBRID_PUBLIC_LEN), true),
            "сцена не собралась: проверенной записи нет на одном из носителей",
        );
        assert_eq!(verdict, (false, false));
        assert_eq!(
            after,
            (Some(HYBRID_PUBLIC_LEN), true),
            "у адреса, замкнутого PQ-бандлом, снят носитель — ровно то, чего \
             правило обещает не делать",
        );
    }
}

#[cfg(test)]
mod path_response_context_tests {
    //! `PATH-RESPONSE-CONTEXT`: продюсер контекста `0x0B`.
    //!
    //! До этой правки продюсера не было вовсе: ответ на path-request собирался
    //! тем же `build_self_announce`, поэтому `path_response (0x0B)` = 0 передач
    //! во всех 27 сценах симулятора при живом `path_request`, а поле
    //! `is_path_response` существовало только на приём.

    use super::*;
    use min_identity::ADDRESS_LEN;
    use min_packet::announce::{CONTEXT_NONE, CONTEXT_PATH_RESPONSE};

    /// Смещение контекст-байта в HEADER_1-announce: flags(1) + hops(1) + адрес.
    const CONTEXT_AT: usize = 1 + 1 + ADDRESS_LEN;

    fn me_and_dest() -> (PrivateIdentity, Destination) {
        let me = PrivateIdentity::generate();
        let dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        (me, dest)
    }

    #[test]
    fn path_request_reply_carries_path_response_context() {
        let (me, dest) = me_and_dest();
        let answer = build_path_response_announce(&me, b"name", &dest, Clock::real());
        assert!(answer.is_path_response);
        assert_eq!(answer.to_bytes()[CONTEXT_AT], CONTEXT_PATH_RESPONSE);
    }

    /// Контрольная рука: тиковая визитка обязана ОСТАТЬСЯ `CONTEXT_NONE`.
    /// Без неё «контекст ставится» было бы неотличимо от «контекст стоит
    /// всегда», а это пометило бы весь announce-трафик узла как ответы.
    #[test]
    fn the_periodic_card_stays_context_none() {
        let (me, dest) = me_and_dest();
        let tick = build_self_announce(&me, b"name", &dest, Clock::real());
        assert!(!tick.is_path_response);
        assert_eq!(tick.to_bytes()[CONTEXT_AT], CONTEXT_NONE);
    }

    /// Пометка не трогает подпись: `build_signed_data` контекст-байт не
    /// покрывает. Если это когда-нибудь перестанет быть правдой, ответ на
    /// path-request перестанет верифицироваться у получателя — то есть
    /// сломается ровно то, ради чего он посылается.
    #[test]
    fn marking_does_not_break_verification() {
        let (me, dest) = me_and_dest();
        let answer = build_path_response_announce(&me, b"name", &dest, Clock::real());
        answer
            .verify(None)
            .expect("помеченный ответ обязан верифицироваться");

        // И байты, кроме контекста, совпадают с непомеченной визиткой той же
        // сборки — то есть пометка меняет РОВНО один байт.
        let mut plain = answer.clone();
        plain.is_path_response = false;
        let (a, b) = (answer.to_bytes(), plain.to_bytes());
        assert_eq!(a.len(), b.len());
        let diff: Vec<usize> = (0..a.len()).filter(|&i| a[i] != b[i]).collect();
        assert_eq!(diff, vec![CONTEXT_AT], "пометка обязана менять один байт");
    }
}

#[cfg(test)]
mod envelope_prefix_collision_tests {
    //! Метка конверта (`0xC0`) — подсказка, а не дискриминатор.
    //!
    //! У классического пакета `encrypted_token` начинается с эфемерного
    //! X25519-ключа, первый байт которого равномерно случаен. Раньше каждый
    //! 256-й такой пакет уходил в разбор SEC-3-конверта, не открывался и
    //! ТИХО терялся — причём proof отправителю уже был отправлен, так что
    //! потеря выглядела доставкой. Наружу это вылезало лишь как
    //! «перемежающийся» падающий тест (`sec5_unverified_strip`, 1 прогон из 4
    //! на полном `--workspace`).
    use super::*;
    use min_identity::{Destination, PrivateIdentity};

    /// Собрать одиночный пакет под парой, у которого первый байт конверта
    /// совпал с меткой SEC-3. Перебор — единственный способ: байт берётся из
    /// эфемерного ключа, задать его нельзя.
    fn paired_packet_with_envelope_prefix(
        recipient: &PrivateIdentity,
        dest_hash: [u8; ADDRESS_LEN],
        sender: [u8; ADDRESS_LEN],
        plaintext: &[u8],
    ) -> (min_packet::DataPacket, PairRegistry) {
        for _ in 0..100_000 {
            let (data, pairs) = under_test_pair(recipient, dest_hash, sender, plaintext);
            if data.encrypted_token.first()
                == Some(&min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX)
            {
                return (data, pairs);
            }
        }
        panic!("за 100k попыток не выпал первый байт 0xC0 — это не 1/256");
    }

    #[test]
    fn paired_packet_starting_with_envelope_prefix_is_not_lost() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let store = min_store::Store::open_in_memory().unwrap();

        let body = "не потеряйся".as_bytes();
        let wire = min_lxmf::build_with_ttl(&alice, bob_lxmf.hash, 1700.0, body, None);
        let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let (data, mut pairs) =
            paired_packet_with_envelope_prefix(&bob, bob_lxmf.hash, alice_lxmf.hash, &wire);
        assert_eq!(
            data.encrypted_token.first(),
            Some(&min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX),
            "заготовка теста: пакет обязан выглядеть конвертом"
        );

        // `A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG`: визитка Alice кладётся в таблицу
        // ЯВНО. Раньше здесь стояла пустая `PathTable`, и тест проходил только
        // потому, что сообщение от неизвестного отправителя шло дальше (с
        // обнулённым SEC-5 телом). Предмет теста — коллизия первого байта, а не
        // приём от незнакомца, поэтому сцена собирается той же, какой её видит
        // узел на практике: автор известен и проверяем.
        let mut table = PathTable::new();
        table.record(
            &min_packet::AnnouncePacket::build(
                &alice,
                &alice_lxmf,
                crate::handlers::past_stamp(0x11),
                b"",
            ),
            alice.public(),
        );

        let out = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true,
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );

        let lxmf = out
            .lxmf
            .expect("пакет под парой не должен теряться из-за совпадения первого байта");
        assert_eq!(
            lxmf.source_hash,
            Destination::single_input(&alice.public(), "lxmf", &["delivery"])
                .unwrap()
                .hash
        );
        assert_eq!(lxmf.timestamp, 1700.0);
    }
}

#[cfg(test)]
mod unknown_source_tests {
    //! `A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG`: отправитель, которого мы ещё НЕ
    //! знаем вовсе (в `path_table` записи нет), — третий случай приёма, и до
    //! этой правки единственный, у которого не было ни удержания, ни повтора.
    //!
    //! Два соседних случая разобраны: знаем и проверили ⇒ принимаем; знаем
    //! только по слим-визитке ⇒ [`DataOutcome::needs_bundle`], сообщение ждёт
    //! привязки и разбирается заново. А «не знаем совсем» проваливалось в
    //! `verified = false`, где `LxmfOutcome::from_parsed` обнуляет ВСЕ поля —
    //! включая `group_msg`. Групповое сообщение исчезало молча, повтора у
    //! оппортунистического fan-out'а нет, и отправителю при этом уже уходил
    //! proof: потеря выглядела доставкой.
    //!
    //! Порядок событий в mesh'е делает это обычным, а не краевым: пакет
    //! приходит по TCP/BLE от соседа сразу, а визитка отправителя — своим
    //! тиком (до секунды позже). Замер на `group_member_relay_offline_owner`:
    //! 3 срыва из 20 прогонов до правки.
    use super::*;
    use min_identity::{Destination, PrivateIdentity};

    #[test]
    fn group_app_msg_from_unknown_source_is_held_not_destroyed() {
        let sender = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let store = min_store::Store::open_in_memory().unwrap();

        let group_id = [0x5au8; 16];
        let ciphertext = vec![0xC1u8; 64];
        let wire =
            min_lxmf::build_mls_app_msg(&sender, my_lxmf.hash, 1700.0, &group_id, &ciphertext);
        let sender_lxmf =
            Destination::single_input(&sender.public(), "lxmf", &["delivery"]).unwrap();
        let (data, mut pairs) = under_test_pair(&me, my_lxmf.hash, sender_lxmf.hash, &wire);

        // Ключевое условие сцены: таблица путей ПУСТА — визитка отправителя
        // ещё не доехала.
        let out = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &me,
            &my_lxmf.hash,
            None,
            &PathTable::new(),
            Some(&store),
            true,
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );

        assert!(
            out.needs_bundle.is_some(),
            "сообщение от неизвестного отправителя обязано быть придержано до \
             привязки, а не разобрано наполовину"
        );
        assert!(
            out.proofs.is_empty(),
            "подтверждать приём того, что мы не приняли, значит показать \
             отправителю доставку вместо потери"
        );
        assert!(
            out.lxmf.is_none(),
            "наверх не уходит пустышка: все поля всё равно были бы обнулены \
             SEC-5, а group_msg — потерян"
        );
    }

    /// `GROUP-SIZE-CEILING-IS-SILENT` шаг 2: груз, собранный Resource'ом,
    /// разбирается потолками НОСИТЕЛЯ.
    ///
    /// Рука берёт Welcome между двумя потолками и утверждает обе половины
    /// разом: одиночный пакет его теряет (DoS-резист цел), а этот вход —
    /// отдаёт байт-в-байт. Без второй половины первая читалась бы как
    /// «потолок поднят везде», без первой — зелень ничего не различала бы.
    #[test]
    fn resource_over_link_reads_a_welcome_past_the_single_packet_cap() {
        let sender = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let sender_lxmf =
            Destination::single_input(&sender.public(), "lxmf", &["delivery"]).unwrap();
        let store = min_store::Store::open_in_memory().unwrap();

        let welcome: Vec<u8> = (0..12_000u32).map(|i| (i ^ 0x5A) as u8).collect();
        assert!(
            (welcome.len() as u64) > min_lxmf::MAX_WELCOME_BYTES
                && (welcome.len() as u64) <= min_lxmf::MAX_WELCOME_CARRIED_BYTES,
            "предусловие сцены: Welcome обязан лежать МЕЖДУ двумя потолками"
        );
        let raw = min_lxmf::build_mls_welcome(&sender, my_lxmf.hash, 1700.0, &welcome)
            .expect("under the carried cap");
        assert!(
            min_lxmf::parse(&raw).expect("parse").mls_welcome.is_none(),
            "контроль: одиночный пакет обязан остаться при своём потолке"
        );

        let mut table = PathTable::new();
        table.seed(
            sender_lxmf.hash,
            min_path::PathEntry {
                public_identity: sender.public(),
                hops: 1,
                transport_id: None,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );

        let out = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &me, true, None)
            .expect("исход обязан быть");
        assert!(
            out.verified,
            "справка об исполнении: без verify SEC-5 срезал бы поле по другой причине"
        );
        assert_eq!(
            out.mls_welcome.as_deref(),
            Some(welcome.as_slice()),
            "груз носителя обязан донести Welcome байт-в-байт"
        );
    }

    /// `A5-OPPORTUNISTIC-HOLD-LIMITS`, смежная половина того же правила.
    ///
    /// Link классический ⇒ Resource может прислать и тот, чью подпись
    /// проверить нечем. Такое письмо доезжало наверх обычным исходом, но с
    /// телом, срезанным SEC-5: пользователь видел ПУСТОЙ ПУЗЫРЬ, а само
    /// сообщение исчезало — повторов у Resource-плеча нет.
    #[test]
    fn resource_over_link_from_an_unknown_sender_is_held_not_shown_empty() {
        let sender = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let store = min_store::Store::open_in_memory().unwrap();
        let raw = min_lxmf::build(&sender, my_lxmf.hash, 1700.0, b"the body you must not show");

        // Таблица путей пуста — отправителя не знаем вовсе.
        let out = ingest_link_lxmf(
            Clock::real(),
            &raw,
            &PathTable::new(),
            Some(&store),
            &me,
            true,
            None,
        )
        .expect("исход обязан быть — молчаливый drop скрыл бы причину");

        assert!(
            out.needs_bundle,
            "Resource от непроверяемого отправителя обязан быть помечен к \
             придерживанию, а не отдан наверх"
        );
        assert!(!out.verified);
        assert!(
            out.content.is_empty(),
            "тело у непроверенного среза́ется SEC-5 — именно поэтому такой \
             исход нельзя показывать пользователю"
        );
        assert_eq!(
            store.inbox_list(10).unwrap().len(),
            0,
            "непринятое сообщение не должно оставлять строки в истории"
        );
    }
}

#[cfg(test)]
mod proof_after_verify_tests {
    //! `PROOF-SENT-BEFORE-SIGNATURE-CHECK`. Транспортный proof уходил сразу
    //! после `min_crypto::decrypt` — то есть до `min_lxmf::parse` и до
    //! проверки подписи. Расшифровка знакомством не является: наш
    //! core-публичный ключ едет в каждой визитке, поэтому запечатать нам может
    //! кто угодно, кто слышал одну, и получить в ответ подтверждение приёма.
    //! У RNS решение о proof'е принимает `proof_strategy` адресата, дефолт —
    //! `PROVE_NONE` (`Destination.py:160`).
    use super::*;
    use min_identity::{Destination, PrivateIdentity};

    struct Scene {
        me: PrivateIdentity,
        my_lxmf: Destination,
        sender: PrivateIdentity,
        table: PathTable,
        store: min_store::Store,
    }

    fn scene() -> Scene {
        let me = PrivateIdentity::generate();
        let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let sender = PrivateIdentity::generate();
        let sender_dest =
            Destination::single_input(&sender.public(), "lxmf", &["delivery"]).unwrap();
        let announce = min_packet::AnnouncePacket::build(
            &sender,
            &sender_dest,
            crate::handlers::past_stamp(0x51),
            b"s",
        );
        let mut table = PathTable::new();
        // Отправитель известен и PQ-привязан — гейт удержания A5 к нему не
        // применяется, значит вопрос решает ровно подпись.
        assert!(table.record(&announce, sender.public()));
        assert!(table.get(&sender_dest.hash).unwrap().is_pq_bound());
        Scene {
            me,
            my_lxmf,
            sender,
            table,
            store: min_store::Store::open_in_memory().unwrap(),
        }
    }

    fn feed(scene: &Scene, plaintext: &[u8]) -> DataOutcome {
        let sender_lxmf =
            Destination::single_input(&scene.sender.public(), "lxmf", &["delivery"]).unwrap();
        let (data, mut pairs) =
            under_test_pair(&scene.me, scene.my_lxmf.hash, sender_lxmf.hash, plaintext);
        handle_incoming_data_paired(
            Clock::real(),
            &data,
            &scene.me,
            &scene.my_lxmf.hash,
            None,
            &scene.table,
            Some(&scene.store),
            true,
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        )
    }

    /// Положительный контроль сцены: настоящее сообщение proof получает.
    /// Без него «нет proof'а» ниже читалось бы как сломанный приём вообще.
    #[test]
    fn verified_message_still_gets_its_proofs() {
        let s = scene();
        let wire = min_lxmf::build(&s.sender, s.my_lxmf.hash, 1700.0, b"real body");
        let out = feed(&s, &wire);
        assert!(
            out.lxmf.as_ref().is_some_and(|m| m.verified),
            "предусловие: сцена доводит сообщение до verified"
        );
        assert!(!out.proofs.is_empty(), "принятому сообщению proof уходит");
    }

    /// Кто угодно, кто слышал нашу визитку, может запечатать нам мусор.
    /// Разобрать его как LXMF нельзя — и подтверждать приём тоже нельзя.
    #[test]
    fn undecodable_payload_gets_no_proof() {
        let s = scene();
        let out = feed(&s, b"this is not an LXMF message at all");
        assert!(out.lxmf.is_none());
        assert!(
            out.proofs.is_empty(),
            "proof на неразобранный payload — подтверждение приёма тому, кто              ничего не доставил"
        );
    }

    /// Самая острая рука: отправитель ИЗВЕСТЕН и привязан, поэтому гейт
    /// удержания A5 его пропускает, а подпись не сходится. До фикса такому
    /// пакету уходил транспортный proof.
    #[test]
    fn known_sender_with_broken_signature_gets_no_proof() {
        let s = scene();
        let mut wire = min_lxmf::build(&s.sender, s.my_lxmf.hash, 1700.0, b"forged body");
        wire[min_lxmf::DESTINATION_LEN * 2] ^= 0xFF;
        let out = feed(&s, &wire);
        assert!(
            out.needs_bundle.is_none(),
            "предусловие руки: привязанный отправитель под удержание A5 не              попадает — иначе тест мерил бы другой гейт"
        );
        assert!(
            out.lxmf.as_ref().is_some_and(|m| !m.verified),
            "предусловие руки: путь ИСПОЛНЕН до конца, подпись не сошлась"
        );
        assert!(
            out.proofs.is_empty(),
            "подтверждать приём сообщения с несошедшейся подписью нельзя"
        );
    }

    /// TASK-255: a group ack and a group-meta fragment are meta, not empty
    /// letters: neither leaves a row in the 1-1 history.
    #[test]
    fn a_group_ack_and_a_fragment_leave_no_empty_letter() {
        let s = scene();
        let ack = min_lxmf::build_group_ack(&s.sender, s.my_lxmf.hash, 1700.0, &[0xA1; 32], 3);
        let frag = min_lxmf::build_group_meta_frag(
            &s.sender,
            s.my_lxmf.hash,
            1701.0,
            &[0xF7; min_lxmf::GROUP_META_FRAG_ID_LEN],
            0,
            2,
            b"chunk",
        );
        for wire in [ack, frag] {
            let out = feed(&s, &wire);
            assert!(
                out.lxmf.as_ref().is_some_and(|m| m.verified),
                "precondition: the message was taken, signature and all"
            );
        }
        assert_eq!(
            s.store.inbox_list(10).unwrap().len(),
            0,
            "group meta is not a letter"
        );
    }
}

#[cfg(test)]
mod group_catchup_meta_tests {
    //! TASK-170 §5: a catch-up is meta, not an empty letter.
    use super::*;
    use min_identity::PrivateIdentity;
    use min_lxmf::{CatchupMessage, GroupCatchup};

    #[test]
    fn a_catchup_carries_meta() {
        let catchup = GroupCatchup {
            group_id: vec![0xE1; 32],
            messages: vec![CatchupMessage {
                msg_ts_ms: 1,
                body: b"late".to_vec(),
            }],
        };
        let me = PrivateIdentity::generate();
        let wire =
            min_lxmf::build_group_catchup(&me, [0xD0; ADDRESS_LEN], 1.0, &catchup).expect("build");
        let parsed = min_lxmf::parse(&wire).expect("parse");
        assert!(carries_meta_payload(&parsed));
    }
}

#[cfg(test)]
mod channel_post_tests {
    //! MSGR-CHANNEL C-S2 — регрессия: channel-post НЕ должен попадать в
    //! inbox subscriber'а (это roster-история, не DM). До фикса handlers.rs
    //! is_meta_msg-чека был дубликат: ChannelPostReceived эмитился +
    //! inbox_insert тоже срабатывал ⇒ subscriber видел пост И в roster-view,
    //! И в DM-thread с owner'ом.
    use super::*;
    use min_identity::{Destination, PrivateIdentity};
    use min_packet::AnnouncePacket;
    use min_store::roster::RosterPolicy;

    fn make_announce(me: &PrivateIdentity) -> AnnouncePacket {
        let dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        AnnouncePacket {
            destination_hash: dest.hash,
            public_key: me.public().to_bytes(),
            name_hash: [0u8; 10],
            random_hash: [0u8; 10],
            signature: [0u8; 64],
            app_data: Vec::new(),
            hops: 0,
            transport_id: None,
            is_path_response: false,
        }
    }

    #[test]
    fn channel_post_does_not_get_inserted_into_inbox() {
        let alice = PrivateIdentity::generate(); // owner
        let bob = PrivateIdentity::generate(); // subscriber
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        // Bob's store: roster owned by Alice (subscribed).
        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(&alice.public_hybrid_bytes(), "ch", RosterPolicy::Group, 1)
            .unwrap();
        let rid_hex = hex::encode(rid);

        // Bob's PathTable знает Alice (нужен для verify-ветки).
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        // Alice кодирует channel-post → Bob (DataPacket).
        let raw =
            min_lxmf::build_channel_post(&alice, bob_lxmf.hash, 1.0, b"hello channel", &rid_hex);
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );

        let outcome = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true, // FT-net4: background_delivery (store не залочен в тесте)
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );

        // outcome.lxmf.channel_id == Some — это channel-post.
        let lxmf = outcome.lxmf.expect("lxmf разобран");
        assert_eq!(
            lxmf.channel_id.as_deref(),
            Some(rid_hex.as_str()),
            "channel_id должен сохраниться (sender-verify применит на emit)"
        );
        assert!(lxmf.verified, "Alice known via PathTable → verified");

        // Главный инвариант: inbox пуст (channel-post НЕ как DM).
        let inbox = store.inbox_list(10).unwrap();
        assert!(
            inbox.is_empty(),
            "channel-post НЕ должен попадать в inbox; got {} строк",
            inbox.len()
        );
    }

    #[test]
    fn regular_dm_still_inserted_after_fix() {
        // Регрессия другой стороны: фикс is_channel_post НЕ ломает обычный
        // путь — DM без channel_id всё ещё пишется в inbox.
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        let raw = min_lxmf::build_with_fields(&alice, bob_lxmf.hash, 1.0, b"normal dm", None, None);
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );
        handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true, // FT-net4: background_delivery (store не залочен в тесте)
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        let inbox = store.inbox_list(10).unwrap();
        assert_eq!(inbox.len(), 1, "обычный DM попадает в inbox");
        assert_eq!(inbox[0].content, b"normal dm");
    }

    /// SCRSEC-2 FT-net3 bug-3: screen-policy (`min:noss`) — пустой meta-LXMF.
    /// Должен пройти как outcome (node.rs эмитит ScreenPolicyReceived), но НЕ
    /// попасть в inbox — иначе пустая строка на каждый chat-open/флип.
    #[test]
    fn screen_policy_not_inserted_into_inbox() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        // FWD-POLICY (единица 15): политика чата едет ОДНИМ пакетом с обоими
        // флагами — проверяем именно его, а не старую однофлаговую форму.
        let raw = min_lxmf::build_screen_policy(&alice, bob_lxmf.hash, 1.0, true, true);
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );

        let outcome = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true, // FT-net4: background_delivery (store не залочен в тесте)
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        let lxmf = outcome.lxmf.expect("lxmf разобран");
        assert!(lxmf.verified, "Alice known via PathTable → verified");
        assert_eq!(lxmf.noss, Some(true), "policy сохранена для emit");
        assert_eq!(
            lxmf.nofwd,
            Some(true),
            "запрет выноса доехал тем же пакетом"
        );
        let inbox = store.inbox_list(10).unwrap();
        assert!(
            inbox.is_empty(),
            "screen-policy НЕ должен попадать в inbox; got {} строк",
            inbox.len()
        );
    }

    /// SCRSEC-2 FT-net3 bug-3: screenshot-notify (`min:ss_taken`) — тот же
    /// инвариант (пустой meta-LXMF не засоряет inbox).
    #[test]
    fn screenshot_taken_not_inserted_into_inbox() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        let raw = min_lxmf::build_screenshot_taken(&alice, bob_lxmf.hash, 1.0);
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );

        let outcome = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true, // FT-net4: background_delivery (store не залочен в тесте)
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        let lxmf = outcome.lxmf.expect("lxmf разобран");
        assert!(lxmf.verified && lxmf.ss_taken, "verified + ss_taken флаг");
        let inbox = store.inbox_list(10).unwrap();
        assert!(
            inbox.is_empty(),
            "screenshot-notify НЕ должен попадать в inbox; got {} строк",
            inbox.len()
        );
    }

    /// GROUP-ROLES FT-net regression (v11): signed `min:member_block`
    /// (admin-block fan-out, пустой meta-LXMF) не попадает в inbox.
    #[test]
    fn member_block_not_inserted_into_inbox() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        let group_id = [0x42u8; 16];
        let target = [0x07u8; ADDRESS_LEN];
        let raw =
            min_lxmf::build_member_block(&alice, bob_lxmf.hash, 1.0, &group_id, &target, true);
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );

        let outcome = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true,
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        let lxmf = outcome.lxmf.expect("lxmf разобран");
        assert!(lxmf.verified, "Alice known via PathTable → verified");
        assert!(
            lxmf.member_block.is_some(),
            "member_block сохранён для consume"
        );
        let inbox = store.inbox_list(10).unwrap();
        assert!(
            inbox.is_empty(),
            "member_block НЕ должен попадать в inbox; got {} строк",
            inbox.len()
        );
    }

    /// FT-net4 bug-2/7: verified DM при locked-Store (DEK свёрнут, фон) +
    /// фоновая доставка ON ⇒ `inbox_insert` даёт `Err(Locked)`, сообщение
    /// уходит в sealed spool (НЕ drop), inbox остаётся пуст до unlock.
    #[test]
    fn locked_inbound_spooled_when_background_on() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        let raw =
            min_lxmf::build_with_fields(&alice, bob_lxmf.hash, 1.0, b"locked-while-bg", None, None);
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );

        store.lock(); // фон: DEK обнулён → inbox_insert вернёт Locked
        let outcome = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true, // background_delivery ON
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        assert!(
            outcome.lxmf.is_none(),
            "spooled ⇒ live-outcome подавлен (LxmfReceived только на drain, без дубля)"
        );
        assert_eq!(
            store.spool_count().unwrap(),
            1,
            "Locked + bg ON ⇒ сообщение в spool"
        );
        // M4: spooled_sender = delivery-dest отправителя ⇒ node.rs эмитит
        // контент-less BackgroundMessageSpooled (FGS-нотиф пока свёрнуто).
        let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        assert_eq!(
            outcome.spooled_sender,
            Some(alice_lxmf.hash),
            "spooled ⇒ spooled_sender = source_hash для нотификации"
        );
    }

    /// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: то же сообщение, доехавшее
    /// дважды (прямая доставка + офлайн-конверт с propagation-ноды поверх
    /// неё), даёт РОВНО ОДНУ строку в inbox'е — и второй раз честно
    /// сообщает об этом флагом `duplicate`.
    ///
    /// **Вторая половина важнее первой:** дубль всё равно возвращается как
    /// `Some(outcome)` с `verified = true`. Ровно на этом стоит подтверждение
    /// приёма (`ingest_secure_app_body` кладёт `pending_acks` по
    /// `is_body && verified`), а без ACK'а отправитель не отличил бы дубль от
    /// потери и слал бы повтор до самого TTL очереди — то есть «дедуп»
    /// превратился бы в вечный шторм.
    #[test]
    fn duplicate_inbound_inserts_once_but_still_acks() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        // Байт-идентичная копия — ровно то, что делает повтор delivery-тика и
        // офлайн-конверт: тот же билдер, тот же зафиксированный wire-ts,
        // Ed25519 детерминирован.
        let raw = min_lxmf::build_with_attachments(
            &alice,
            bob_lxmf.hash,
            1750000000.5,
            b"one and only",
            None,
            None,
            None,
            &[],
        );

        let first = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
            .expect("первая копия разобрана");
        assert!(!first.duplicate, "первая доставка — не дубль");
        assert_eq!(store.inbox_list(10).unwrap().len(), 1);

        let second = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
            .expect("дубль тоже разобран — иначе подтверждать приём было бы нечем");
        assert!(second.duplicate, "вторая копия помечена дублем");
        assert!(
            second.verified,
            "дубль остаётся verified ⇒ ACK уходит и повторы отправителя прекращаются"
        );
        assert_eq!(
            store.inbox_list(10).unwrap().len(),
            1,
            "второй строки в чате не появилось"
        );
    }

    /// Контрфакт к тесту выше: РАЗНЫЕ сообщения от того же пира дедуп не
    /// трогает. Без него «дедуп» мог бы схлопывать переписку целиком, и
    /// первый тест это бы не заметил.
    #[test]
    fn distinct_messages_from_same_peer_both_land() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        for (ts, body) in [
            (1750000000.5f64, &b"first"[..]),
            (1750000001.5, &b"second"[..]),
        ] {
            let raw = min_lxmf::build_with_attachments(
                &alice,
                bob_lxmf.hash,
                ts,
                body,
                None,
                None,
                None,
                &[],
            );
            let out = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
                .expect("разобрано");
            assert!(!out.duplicate);
        }
        assert_eq!(store.inbox_list(10).unwrap().len(), 2);
    }

    /// `UX-D-3-resource-via-relay`: крупное вложение, приехавшее Resource'ом
    /// от пира за ретрансляторами, помечается `via_relay` — как и текст от
    /// того же пира. Раньше флаг ставил только одиночный пакет, и одна и та же
    /// переписка выглядела «через релей» ровно до первого вложения.
    ///
    /// Расстояние берётся из path-table (`hops` announce отправителя) —
    /// собранный Resource'ом груз своего hop-счётчика не имеет.
    #[test]
    fn resource_lxmf_from_relayed_peer_is_marked_via_relay() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let mut relayed = make_announce(&alice);
        relayed.hops = 2;
        table.record(&relayed, alice.public());

        let raw = min_lxmf::build_with_attachments(
            &alice,
            bob_lxmf.hash,
            1750000000.5,
            b"big attachment body",
            None,
            None,
            None,
            &[],
        );
        let out = ingest_link_lxmf(
            Clock::real(),
            &raw,
            &table,
            Some(&store),
            &bob,
            true,
            Some("deadbeef".to_owned()),
        )
        .expect("разобрано");

        assert!(out.verified, "предпосылка теста: отправитель проверяем");
        assert!(
            out.via_relay,
            "вложение от пира за двумя хопами обязано нести ту же метку пути, \
             что и текст от него же"
        );
    }

    /// Контрольная рука к тесту выше. Без неё «ставим `true` всегда» прошло бы
    /// проверку: сосед в одном хопе — не релей, и иконка у него означала бы
    /// ровно ничего.
    #[test]
    fn resource_lxmf_from_direct_neighbour_is_not_via_relay() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        // `make_announce` даёт `hops = 0` — пир услышан напрямую.
        table.record(&make_announce(&alice), alice.public());

        let raw = min_lxmf::build_with_attachments(
            &alice,
            bob_lxmf.hash,
            1750000000.5,
            b"big attachment body",
            None,
            None,
            None,
            &[],
        );
        let out = ingest_link_lxmf(
            Clock::real(),
            &raw,
            &table,
            Some(&store),
            &bob,
            true,
            Some("deadbeef".to_owned()),
        )
        .expect("разобрано");

        assert!(out.verified, "предпосылка теста: отправитель проверяем");
        assert!(!out.via_relay, "прямой сосед — не через релей");
    }

    /// FT-net4 bug-2/7 (Resource-over-Link follow-up): крупное вложение,
    /// пришедшее по Resource-over-Link (`ingest_link_lxmf`), при locked-DEK
    /// (фон) + toggle ON уходит в sealed spool (НЕ drop) и сигналит
    /// `spooled_sender` ⇒ node.rs шлёт `BackgroundMessageSpooled`. Закрывает
    /// последний residual трека attachment-spool (раньше этот путь дропал).
    #[test]
    fn resource_lxmf_attachment_spooled_when_locked_bg_on() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        // raw signed-LXMF с картинкой — тело Resource-over-Link (уже Link/
        // Resource-decrypted, БЕЗ identity-encrypt'а, как в проде).
        let img = vec![0x89u8; 4096];
        let raw = min_lxmf::build_with_attachments(
            &alice,
            bob_lxmf.hash,
            1.0,
            b"big photo",
            None,
            None,
            Some(("png", &img)),
            &[],
        );

        store.lock(); // фон: DEK обнулён → inbox_insert вернёт Locked
        let outcome = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
            .expect("signed-LXMF разобран");
        assert_eq!(
            outcome.spooled_sender,
            Some(alice_lxmf.hash),
            "Resource-over-Link locked+bg ON ⇒ spooled_sender для нотификации"
        );
        assert_eq!(
            store.spool_count().unwrap(),
            1,
            "крупное вложение ушло в spool (не drop)"
        );
        assert!(
            store.inbox_list(10).unwrap().is_empty(),
            "inbox пуст до unlock (live-вставки нет, drain восстановит)"
        );
    }

    /// FT-net4 bug-2/7: тот же сценарий, но фоновая доставка OFF ⇒ текущий
    /// hard-drop (spool пуст). Red-line максимальной паранойи: ноль in-flight
    /// буфера на диске ценой потери фоновых сообщений.
    #[test]
    fn locked_inbound_dropped_when_background_off() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        let raw =
            min_lxmf::build_with_fields(&alice, bob_lxmf.hash, 1.0, b"locked-no-bg", None, None);
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );

        store.lock();
        let _ = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            false, // background_delivery OFF
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        assert_eq!(
            store.spool_count().unwrap(),
            0,
            "Locked + bg OFF ⇒ drop, spool пуст"
        );
    }

    /// FT-net4 bug-2/7 regression: group-meta (kp_req, empty content) при
    /// locked-Store + bg ON НЕ должен попадать в spool (SpoolRecord не несёт
    /// group-поля) И НЕ подавлять out.lxmf — иначе node.rs пропустил бы
    /// `handle_incoming_group_meta` (гейт `if let Some(lxmf)`), сломав
    /// MLS-handshake в фоне + всплыл бы пустой LxmfReceived на drain.
    #[test]
    fn locked_group_meta_not_spooled_outcome_preserved() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        // kp_req: empty content/title, kp_request=true (group-meta).
        let raw = min_lxmf::build_kp_request(&alice, bob_lxmf.hash, 1.0);
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );

        store.lock();
        let outcome = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true, // bg ON — но group-meta всё равно не спулится
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        assert_eq!(
            store.spool_count().unwrap(),
            0,
            "group-meta НЕ спулится (нет group-полей в SpoolRecord)"
        );
        assert!(
            outcome.lxmf.is_some(),
            "out.lxmf сохранён ⇒ node.rs вызовет handle_incoming_group_meta"
        );
        assert!(
            outcome.lxmf.unwrap().kp_request,
            "kp_request долетел до group-meta-диспатчера"
        );
    }

    /// FT-net4 bug-2/7 follow-up: opportunistic DM с inline-вложением при
    /// locked-Store + bg ON ТЕПЕРЬ спулится (`SpoolRecord` v2 несёт image/files)
    /// ⇒ drain восстановит фото. out.lxmf подавлен (как text-DM);
    /// `BackgroundMessageSpooled` эмитит drain на unlock.
    #[test]
    fn locked_inline_attachment_spooled() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        // Маленькое вложение ⇒ opportunistic plain DataPacket (доходит сюда).
        let raw = min_lxmf::build_with_attachments(
            &alice,
            bob_lxmf.hash,
            1.0,
            b"with pic",
            None,
            None,
            Some(("img.png", &[0x89, 0x50, 0x4E, 0x47])),
            &[],
        );
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );

        store.lock();
        let outcome = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true, // bg ON ⇒ вложение спулится
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        assert_eq!(
            store.spool_count().unwrap(),
            1,
            "attachment-DM спулится (SpoolRecord v2 несёт image)"
        );
        assert!(
            outcome.lxmf.is_none(),
            "spooled ⇒ live-outcome подавлен (drain эмитит на unlock)"
        );
        assert!(
            outcome.spooled_sender.is_some(),
            "сигнал node.rs для BackgroundMessageSpooled-нотифа"
        );
    }

    /// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: the owner's invite arrives over
    /// the secure session as an empty-body meta message. It must not land in
    /// the 1-1 history as an empty bubble. Proof of execution: the outcome
    /// still carries the blob, so the branch ran and only the inbox was
    /// skipped.
    #[test]
    fn roster_invite_meta_does_not_land_in_inbox() {
        let alice = PrivateIdentity::generate(); // owner
        let bob = PrivateIdentity::generate(); // invitee
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());
        let blob =
            min_store::roster_invite::sign_invite(&alice, "ch", RosterPolicy::Group, 1).unwrap();
        let raw = min_lxmf::build_roster_invite(&alice, bob_lxmf.hash, 1_750_000_000.5, &blob);

        let out = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
            .expect("parsed");
        assert!(out.verified, "scene: the owner is verified");
        assert_eq!(out.roster_invite_blob.as_deref(), Some(&blob[..]));
        assert_eq!(
            store.inbox_list(10).unwrap().len(),
            0,
            "an invite meta message must not create an inbox row",
        );
    }

    /// SEC-5: an invite field from a sender whose signature does not verify is
    /// stripped before it can reach the dispatcher. The control arm is the
    /// test above: the same wire from a correctly-bound sender keeps the blob.
    /// Here the path table binds the sender's address to a different
    /// (PQ-bound) key, so verification fails without taking the A5 hold branch.
    #[test]
    fn roster_invite_blob_is_stripped_for_unverified_sender() {
        let alice = PrivateIdentity::generate();
        let impostor = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), impostor.public());
        let blob =
            min_store::roster_invite::sign_invite(&alice, "ch", RosterPolicy::Group, 1).unwrap();
        let raw = min_lxmf::build_roster_invite(&alice, bob_lxmf.hash, 1_750_000_000.5, &blob);

        let out = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
            .expect("parsed");
        assert!(!out.verified, "scene: signature must not verify");
        assert!(!out.needs_bundle, "scene: must not take the A5 hold branch");
        assert!(
            out.roster_invite_blob.is_none(),
            "SEC-5: unverified sender's invite field must be stripped",
        );
    }

    /// Wire cap guard: `min_lxmf::MAX_ROSTER_INVITE_BYTES` lives in min-lxmf,
    /// which cannot see the invite format in min-store. The largest legal
    /// invite (a name of `MAX_NAME_LEN` bytes) must survive build and ingest;
    /// the encoder silently drops an over-cap blob, so a format that outgrew
    /// the cap would otherwise ship invites that never arrive.
    #[test]
    fn roster_invite_with_longest_name_fits_the_wire_cap() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());
        let name = "n".repeat(min_store::roster_invite::MAX_NAME_LEN);
        let blob =
            min_store::roster_invite::sign_invite(&alice, &name, RosterPolicy::Group, 1).unwrap();
        let raw = min_lxmf::build_roster_invite(&alice, bob_lxmf.hash, 1_750_000_000.5, &blob);

        let out = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
            .expect("parsed");
        assert!(out.verified, "scene: the owner is verified");
        assert!(
            out.roster_invite_blob.as_deref() == Some(&blob[..]),
            "a {}-byte invite must fit MAX_ROSTER_INVITE_BYTES ({})",
            blob.len(),
            min_lxmf::MAX_ROSTER_INVITE_BYTES,
        );
    }
}

#[cfg(test)]
mod link_context_tests {
    //! G7 LINK_IDENTIFY + G8 REQUEST/RESPONSE receiver-side arms:
    //! build packet с правильным контекстом, скармливаем
    //! `handle_incoming_link_data` поверх LinkRegistry с известным
    //! session-key — проверяем поведение arm'а (G7 = слот+outcome;
    //! G8 v1 = scope-cut log-and-drop, без mutation).
    use super::*;
    use min_identity::PrivateIdentity;
    use std::time::Instant;
    use zeroize::Zeroizing;

    fn fresh_session(link_id: [u8; 16], key: [u8; 64]) -> link_state::LinkSession {
        session_with_role(link_id, key, link_state::LinkRole::Responder)
    }

    fn session_with_role(
        link_id: [u8; 16],
        key: [u8; 64],
        role: link_state::LinkRole,
    ) -> link_state::LinkSession {
        // last_inbound в прошлом — чтобы тесты могли отличить refresh от no-op.
        let then = Instant::now() - std::time::Duration::from_secs(100);
        link_state::LinkSession {
            link_id,
            derived_key: Zeroizing::new(key),
            role,
            target_kind: link_state::LinkTargetKind::Delivery,
            state: link_state::LinkState::Active,
            activated_at: then,
            last_inbound: then,
            last_keepalive_sent: None,
            awaiting_reply_since: None,
            verified_identity: None,
            rtt: None,
            responder_lp_wire: None,
            source: None,
            pq: Default::default(),
        }
    }

    #[test]
    fn good_identify_sets_verified_identity_and_outcome() {
        let initiator = PrivateIdentity::generate();
        let link_id = [0x11u8; 16];
        let key = [0x22u8; 64];

        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(fresh_session(link_id, key));

        let pkt = link_state::build_identify_packet(link_id, &key, &initiator)
            .expect("build_identify_packet");
        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        let expected_pub = initiator.public_bytes();
        assert_eq!(outcome.identified, Some((link_id, expected_pub)));
        assert_eq!(registry.verified_identity(&link_id), Some(expected_pub));
    }

    #[test]
    fn tampered_signature_rejected_no_outcome() {
        let initiator = PrivateIdentity::generate();
        let link_id = [0x33u8; 16];
        let key = [0x44u8; 64];

        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(fresh_session(link_id, key));

        // Build the proof by hand, spoil the signature, and seal it under the
        // real link AEAD so the packet reaches the signature check.
        let pubkey64 = initiator.public_bytes();
        let mut signed = [0u8; 16 + 64];
        signed[..16].copy_from_slice(&link_id);
        signed[16..].copy_from_slice(&pubkey64);
        let mut signature = initiator.sign(&signed);
        signature[0] ^= 0x01; // tamper

        let proof = min_packet::identify::IdentifyProof {
            pubkey64,
            signature,
        };
        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &proof.pack(),
            min_packet::identify::LINKIDENTIFY_CONTEXT,
            link_state::LinkRole::Responder,
        );

        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        assert_eq!(outcome.identified, None, "tampered sig — нет identified");
        assert_eq!(
            registry.verified_identity(&link_id),
            None,
            "verified_identity осталось None после провала verify"
        );
    }

    #[test]
    fn malformed_payload_rejected_no_panic() {
        let link_id = [0x55u8; 16];
        let key = [0x66u8; 64];

        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(fresh_session(link_id, key));

        // 100 байт мусора (PROOF_DATA_LEN=128, длина не сойдётся).
        let garbage = vec![0xCDu8; 100];
        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &garbage,
            min_packet::identify::LINKIDENTIFY_CONTEXT,
            link_state::LinkRole::Responder,
        );

        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        assert_eq!(outcome.identified, None);
        assert_eq!(registry.verified_identity(&link_id), None);
    }

    /// WIRE-CRYPTO-2 S4: строит входящий Link `DataPacket` через `seal_link`
    /// (XChaCha20-Poly1305). `session_role` — роль СЕССИИ в registry (= «мы»);
    /// `handle_incoming_link_data` ждёт `expected_dir = session_role.rx_dir()`,
    /// поэтому пакет, как пришедший от ПИРА, печатается тем же dir.
    fn encrypt_link_packet(
        link_id: [u8; 16],
        key: &[u8; 64],
        plain: &[u8],
        context: u8,
        session_role: link_state::LinkRole,
    ) -> min_packet::DataPacket {
        let cipher = min_crypto::seal_link(key, &link_id, session_role.rx_dir(), 0, plain);
        min_packet::DataPacket::new_for_link(link_id, cipher, context)
    }

    /// TASK-170 §3.3: a pair ack over a Link reaches the node loop as bytes;
    /// matching it against the outbound pairs is the loop's.
    #[test]
    fn pair_ack_arm_surfaces_the_ack() {
        let link_id = [0xB3u8; 16];
        let key = [0xB4u8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(session_with_role(
            link_id,
            key,
            link_state::LinkRole::Responder,
        ));
        let ack = min_crypto::pair_envelope::pair_ack(&[0x42u8; 32]);
        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &ack,
            min_packet::CONTEXT_PAIR_ACK,
            link_state::LinkRole::Responder,
        );
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut NonceTracker::new(),
            0,
            &no_stamp_gate(),
        );
        assert_eq!(outcome.pair_ack.as_deref(), Some(&ack[..]));
        assert_eq!(outcome.unknown_context, None);
    }

    /// ANNOUNCE-A3b: запрос бандла доезжает до node_loop'а вместе с адресом,
    /// который просят, — решение «наш ли это адрес» принимается выше.
    #[test]
    fn pq_bundle_request_arm_surfaces_wanted_address() {
        let link_id = [0xB1u8; 16];
        let key = [0xB2u8; 64];
        let wanted = [0x77u8; ADDRESS_LEN];
        let challenge = [0x5Cu8; min_ratchet::pq_bundle::FRESHNESS_LEN];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(session_with_role(
            link_id,
            key,
            link_state::LinkRole::Responder,
        ));

        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &min_ratchet::pq_bundle::encode_split_bundle_request(
                &wanted,
                min_ratchet::pq_bundle::PqBundleWant::Verify,
                &challenge,
            ),
            min_packet::CONTEXT_PQ_BUNDLE_REQ,
            link_state::LinkRole::Responder,
        );
        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );
        assert_eq!(
            outcome.pq_bundle_request,
            Some((
                link_id,
                min_ratchet::pq_bundle::PqBundleRequest {
                    wanted,
                    want: min_ratchet::pq_bundle::PqBundleWant::Verify,
                    challenge,
                }
            ))
        );

        // Битый payload того же контекста — тихий drop, Link жив.
        let bad = encrypt_link_packet(
            link_id,
            &key,
            b"not-a-request",
            min_packet::CONTEXT_PQ_BUNDLE_REQ,
            link_state::LinkRole::Responder,
        );
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &bad,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );
        assert_eq!(outcome.pq_bundle_request, None);
        assert!(registry.get(&link_id).is_some());
    }

    /// TASK-170 §3.0: "busy" shares the request's context and is told from
    /// it by its first byte, so it is not dropped as a malformed request.
    #[test]
    fn pq_bundle_busy_arm_surfaces_retry_after() {
        let link_id = [0xB3u8; 16];
        let key = [0xB4u8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(session_with_role(
            link_id,
            key,
            link_state::LinkRole::Initiator,
        ));
        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &min_ratchet::pq_bundle::encode_bundle_busy(321),
            min_packet::CONTEXT_PQ_BUNDLE_REQ,
            link_state::LinkRole::Initiator,
        );
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut NonceTracker::new(),
            0,
            &no_stamp_gate(),
        );
        assert_eq!(outcome.pq_bundle_busy, Some((link_id, 321)));
        assert_eq!(outcome.pq_bundle_request, None);
    }

    #[test]
    fn keepalive_probe_on_responder_echoes_reply_and_refreshes() {
        // RNS-2: responder на probe 0xFF — note_inbound + keepalive_reply.
        let link_id = [0xD1u8; 16];
        let key = [0xD2u8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(session_with_role(
            link_id,
            key,
            link_state::LinkRole::Responder,
        ));
        let inserted_inbound = registry.get(&link_id).unwrap().last_inbound;

        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &[link_state::KEEPALIVE_PROBE],
            min_packet::CONTEXT_KEEPALIVE,
            link_state::LinkRole::Responder,
        );
        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        assert_eq!(
            outcome.keepalive_reply,
            Some(link_id),
            "echo-reply запрошен"
        );
        assert!(
            registry.get(&link_id).unwrap().last_inbound > inserted_inbound,
            "last_inbound освежён probe'ом"
        );
    }

    #[test]
    fn lrrtt_records_link_rtt() {
        // RNS-C2-S3b: валидный LRRTT-пакет → registry.rtt заполнен, link жив.
        let link_id = [0xE1u8; 16];
        let key = [0xE2u8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(session_with_role(
            link_id,
            key,
            link_state::LinkRole::Responder,
        ));
        let inserted_inbound = registry.get(&link_id).unwrap().last_inbound;

        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &min_packet::encode_rtt(0.0428),
            min_packet::LRRTT_CONTEXT,
            link_state::LinkRole::Responder,
        );
        let mut nonce = NonceTracker::new();
        handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        assert_eq!(
            registry.rtt(&link_id).map(f64::to_bits),
            Some(0.0428f64.to_bits()),
            "RTT записан bit-exact"
        );
        assert!(
            registry.get(&link_id).unwrap().last_inbound > inserted_inbound,
            "last_inbound освежён LRRTT-пакетом"
        );
    }

    #[test]
    fn lrrtt_bad_decode_keeps_link() {
        // RNS-C2-S3b: кривой LRRTT-payload (не msgpack f64) → rtt остаётся
        // None, но линк ЖИВ (ignore + keep-link, не teardown).
        let link_id = [0xE3u8; 16];
        let key = [0xE4u8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(session_with_role(
            link_id,
            key,
            link_state::LinkRole::Responder,
        ));

        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &[0xCA, 0x3F, 0x00, 0x00], // msgpack float32 — decode_rtt отвергнет
            min_packet::LRRTT_CONTEXT,
            link_state::LinkRole::Responder,
        );
        let mut nonce = NonceTracker::new();
        handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        assert_eq!(registry.rtt(&link_id), None, "кривой RTT не записан");
        assert!(
            registry.get(&link_id).is_some(),
            "линк жив после bad-LRRTT (ignore + keep-link)"
        );
    }

    #[test]
    fn keepalive_reply_on_initiator_refreshes_no_echo() {
        // RNS-2: initiator на reply 0xFE — note_inbound, БЕЗ нового echo
        // (иначе бесконечный пинг-понг).
        let link_id = [0xD3u8; 16];
        let key = [0xD4u8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(session_with_role(
            link_id,
            key,
            link_state::LinkRole::Initiator,
        ));
        let inserted_inbound = registry.get(&link_id).unwrap().last_inbound;

        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &[link_state::KEEPALIVE_REPLY],
            min_packet::CONTEXT_KEEPALIVE,
            link_state::LinkRole::Initiator,
        );
        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        assert_eq!(outcome, opened_only(link_id), "без echo на reply");
        assert!(
            registry.get(&link_id).unwrap().last_inbound > inserted_inbound,
            "last_inbound освежён reply'ем"
        );
    }

    /// The outcome of a frame that opened and asked for nothing.
    fn opened_only(link_id: [u8; 16]) -> LinkDataOutcome {
        LinkDataOutcome {
            opened: Some(link_id),
            ..LinkDataOutcome::default()
        }
    }

    #[test]
    fn keepalive_probe_on_initiator_ignored_no_refresh() {
        // Mirror Link.py:974: initiator НЕ считает чужой probe признаком
        // живости и не отвечает.
        let link_id = [0xD5u8; 16];
        let key = [0xD6u8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(session_with_role(
            link_id,
            key,
            link_state::LinkRole::Initiator,
        ));
        let inserted_inbound = registry.get(&link_id).unwrap().last_inbound;

        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &[link_state::KEEPALIVE_PROBE],
            min_packet::CONTEXT_KEEPALIVE,
            link_state::LinkRole::Initiator,
        );
        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        assert_eq!(outcome, opened_only(link_id));
        assert_eq!(
            registry.get(&link_id).unwrap().last_inbound,
            inserted_inbound,
            "probe на initiator-стороне не освежает last_inbound"
        );
    }

    #[test]
    fn g8_request_decoded_logged_no_state_mutation() {
        // G8 v1 scope-cut: REQUEST arm decode + trace + drop, без mutation.
        // Тест ловит регрессии «крэш на REQUEST» и «outcome populated».
        let link_id = [0x77u8; 16];
        let key = [0x88u8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(fresh_session(link_id, key));

        let req = min_packet::request::Request {
            time_s: 1700.0,
            path_hash: [0xAA; 16],
            data: Some(b"ping".to_vec()),
        };
        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &req.pack(),
            min_packet::request::REQUEST_CONTEXT,
            link_state::LinkRole::Responder,
        );

        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        // `PKT-F10d` G1: раньше здесь стояло `outcome == default` («G8 v1 не
        // мутирует исход, потребителя нет»). Потребитель появился —
        // propagation-синк, — и REQUEST обязан доехать до `node_loop`.
        let (out_link, request_id, out_req) = outcome
            .request
            .expect("REQUEST должен доехать до node_loop");
        assert_eq!(out_link, link_id);
        assert_eq!(out_req, req);
        assert_eq!(
            request_id,
            min_packet::request::truncated_hash(&req.pack()),
            "request_id считается по тем же байтам, что у отправителя"
        );
        assert_eq!(
            registry.verified_identity(&link_id),
            None,
            "REQUEST не должен трогать identity-слот"
        );
    }

    #[test]
    fn g8_response_decoded_logged_no_state_mutation() {
        let link_id = [0x99u8; 16];
        let key = [0xAAu8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(fresh_session(link_id, key));

        let resp = min_packet::request::Response {
            request_id: [0xBB; 16],
            response: Some(b"pong".to_vec()),
        };
        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &resp.pack(),
            min_packet::request::RESPONSE_CONTEXT,
            link_state::LinkRole::Responder,
        );

        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        let (out_link, out_resp) = outcome.response.expect("RESPONSE доезжает до node_loop");
        assert_eq!(out_link, link_id);
        assert_eq!(out_resp, resp);
        assert_eq!(registry.verified_identity(&link_id), None);
    }

    #[test]
    fn g8_malformed_request_dropped_no_panic() {
        let link_id = [0xBBu8; 16];
        let key = [0xCCu8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(fresh_session(link_id, key));

        // 5 байт мусора — не msgpack-array-3.
        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &[0x00, 0x01, 0x02, 0x03, 0x04],
            min_packet::request::REQUEST_CONTEXT,
            link_state::LinkRole::Responder,
        );
        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );
        assert_eq!(outcome, opened_only(link_id));
    }
}

#[cfg(test)]
mod warm_up_tests {
    //! ANNOUNCE-A2: путь к пиру должен переживать рестарт независимо от того,
    //! получен ли уже его PQ-бандл. До A2 warm-up умел читать только hybrid
    //! (2016B) и на core-only записи молча терял путь.
    use super::*;
    use min_identity::Destination;
    use min_store::known_dest::KnownDest;

    /// Записать в `known_destinations` строку о пире, про которого известны
    /// только core-ключи (PQ-бандл ещё не запрашивали).
    fn seed_core_only(
        store: &min_store::Store,
        clock: Clock,
        peer: &PrivateIdentity,
    ) -> Destination {
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();
        let core_only = PublicIdentity::from_bytes(&peer.public().to_bytes()).unwrap();
        assert!(!core_only.is_pq_bound());
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: dest.hash,
                identity_pub: core_only.stored_bytes(),
                next_hop: Some([0x42; ADDRESS_LEN]),
                hops: 3,
                last_seen_ms: clock.unix_ms_i64(),
                prekey: None,
            })
            .unwrap();
        dest
    }

    /// Гейт A2: рестарт с core-only записью НЕ теряет путь.
    #[test]
    fn warm_up_restores_path_from_core_only_record() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let peer = PrivateIdentity::generate();
        let dest = seed_core_only(&store, clock, &peer);

        let mut table = PathTable::new();
        warm_up_path_table(clock, &store, &mut table);

        let entry = table
            .get(&dest.hash)
            .expect("путь поднят из core-only записи");
        assert_eq!(entry.hops, 3);
        assert_eq!(entry.transport_id, Some([0x42; ADDRESS_LEN]));
        // Ключи те же ⇒ classic-путь (шифрование к пиру, verify подписи) готов.
        assert_eq!(entry.public_identity.to_bytes(), peer.public().to_bytes());
        // PQ-ключа нет, и таблица про это честно говорит — это вход для A4.
        assert!(!entry.is_pq_bound());
        // Адрес по такой identity не восстанавливается: он коммитит к ML-DSA
        // pub, которого у нас нет. Ключ таблицы — адрес из announce, не hash().
        assert_eq!(entry.identity_hash(), None);
        assert_ne!(entry.public_identity.hash(), dest.identity_hash);
    }

    /// Регрессия: bound-запись по-прежнему поднимается как bound, и её адрес
    /// пересчитывается из identity (S8c).
    #[test]
    fn warm_up_restores_bound_record_as_bound() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let peer = PrivateIdentity::generate();
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: dest.hash,
                identity_pub: peer.public().stored_bytes(),
                next_hop: None,
                hops: 1,
                last_seen_ms: clock.unix_ms_i64(),
                prekey: None,
            })
            .unwrap();

        let mut table = PathTable::new();
        warm_up_path_table(clock, &store, &mut table);

        let entry = table.get(&dest.hash).expect("путь поднят");
        assert!(entry.is_pq_bound());
        assert_eq!(entry.identity_hash(), Some(dest.identity_hash));
    }
}

#[cfg(test)]
mod path_admission_tests {
    //! Правила приёма пути, которых у нас не было, а у RNS они стоят в одном
    //! условии с записью в таблицу (`Transport.py:1731-1740`).
    use super::*;
    use min_identity::Destination;
    use min_packet::AnnouncePacket;
    use min_store::known_dest::KnownDest;

    fn announce_with_hops(id: &PrivateIdentity, hops: u8) -> (AnnouncePacket, Destination) {
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        let mut a = AnnouncePacket::build(id, &dest, crate::handlers::past_stamp(0x31), b"x");
        a.hops = hops;
        (a, dest)
    }

    /// `PATH-RECORD-HAS-NO-HOPS-CEILING`: релей дропал на `MAX_HOPS`, а приём
    /// пути писал запись при любом `hops` до 255 — защита была одна.
    ///
    /// Контрфакт на той же сцене (`hops` ровно по потолку) проходит, значит
    /// красное — про потолок, а не про сломанный приём.
    #[test]
    fn announce_beyond_the_hop_ceiling_is_not_recorded() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let peer = PrivateIdentity::generate();

        let (over, over_dest) = announce_with_hops(&peer, u8::MAX);
        let mut table = PathTable::new();
        assert!(
            handle_incoming_announce(clock, &over, &mut table, Some(&store)).is_none(),
            "hops = 255 за потолком — путь писать нельзя"
        );
        assert!(table.get(&over_dest.hash).is_none());
        assert_eq!(
            store.known_dest_load_all().unwrap().len(),
            0,
            "на диск такая запись тоже не уходит"
        );

        let other = PrivateIdentity::generate();
        let (at_limit, at_dest) = announce_with_hops(&other, crate::relay::MAX_HOPS);
        assert!(
            handle_incoming_announce(clock, &at_limit, &mut table, Some(&store)).is_some(),
            "ровно по потолку — принимается"
        );
        assert!(table.get(&at_dest.hash).is_some());
    }

    /// `PATH-WARMUP-UNORDERED-OVER-CAP`: когда строк на диске больше
    /// RAM-потолка, старт обязан оставить САМЫЕ СВЕЖИЕ, а не произвольные.
    /// До фикса всем записям ставился один и тот же `last_seen`, и
    /// `min_by_key` выбирал среди равных по порядку обхода `HashMap`.
    #[test]
    fn warm_up_over_cap_keeps_the_freshest_paths() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let now_ms = clock.unix_ms_i64();
        // 6 записей, возраст различается минутами; RAM-потолок — 4.
        let mut dests = Vec::new();
        for i in 0..6u8 {
            let peer = PrivateIdentity::generate();
            let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();
            let core_only = PublicIdentity::from_bytes(&peer.public().to_bytes()).unwrap();
            store
                .known_dest_upsert(&KnownDest {
                    dest_hash: dest.hash,
                    identity_pub: core_only.stored_bytes(),
                    next_hop: None,
                    hops: i,
                    // i = 0 самая старая, i = 5 самая свежая.
                    last_seen_ms: now_ms - (6 - i as i64) * 60_000,
                    prekey: None,
                })
                .unwrap();
            dests.push(dest);
        }
        assert_eq!(
            store.known_dest_load_all().unwrap().len(),
            6,
            "справка об исполнении: на диске действительно шесть строк"
        );

        let mut table = PathTable::with_cap(4);
        warm_up_path_table(clock, &store, &mut table);

        assert_eq!(table.len(), 4, "потолок соблюдён");
        for (i, dest) in dests.iter().enumerate() {
            let kept = table.get(&dest.hash).is_some();
            assert_eq!(
                kept,
                i >= 2,
                "запись #{i} (возраст {} мин) — kept = {kept}, а должно быть {}",
                6 - i,
                i >= 2
            );
        }
    }

    /// `KNOWN-DEST-NEVER-PURGED`: просроченная строка теперь не только
    /// пропускается при чтении, но и уходит с диска.
    #[test]
    fn warm_up_prunes_expired_rows_from_disk() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let now_ms = clock.unix_ms_i64();
        let ttl_ms = min_path::DEFAULT_PATH_TTL.as_millis() as i64;
        let stale_peer = PrivateIdentity::generate();
        let live_peer = PrivateIdentity::generate();
        for (peer, last_seen_ms) in [
            (&stale_peer, now_ms - ttl_ms - 60_000),
            (&live_peer, now_ms),
        ] {
            let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();
            let core_only = PublicIdentity::from_bytes(&peer.public().to_bytes()).unwrap();
            store
                .known_dest_upsert(&KnownDest {
                    dest_hash: dest.hash,
                    identity_pub: core_only.stored_bytes(),
                    next_hop: None,
                    hops: 1,
                    last_seen_ms,
                    prekey: None,
                })
                .unwrap();
        }
        assert_eq!(store.known_dest_load_all().unwrap().len(), 2);

        let mut table = PathTable::new();
        warm_up_path_table(clock, &store, &mut table);

        let left = store.known_dest_load_all().unwrap();
        assert_eq!(left.len(), 1, "просроченная строка удалена, а не пропущена");
        let live_dest =
            Destination::single_input(&live_peer.public(), "lxmf", &["delivery"]).unwrap();
        assert_eq!(left[0].dest_hash, live_dest.hash);
    }
}

#[cfg(test)]
mod slim_announce_tests {
    //! ANNOUNCE-A5: приём слим-визитки. Проверяется не кодек (он в min-packet),
    //! а **решение узла**: чем он проверяет адрес и что делает, когда проверить
    //! нечем.
    use super::*;
    use min_identity::Destination;
    use min_packet::AnnouncePacket;
    use min_store::known_dest::KnownDest;

    /// Собрать визитку, называющую ЧУЖОЙ адрес, и честно подписать её своим
    /// ключом. Ровно то, что после слима может сделать кто угодно: адрес в
    /// визитке больше не пересчитывается из её же содержимого.
    fn forge_announce_for(attacker: &PrivateIdentity, victim_dest: &Destination) -> AnnouncePacket {
        let attacker_dest =
            Destination::single_input(&attacker.public(), "lxmf", &["delivery"]).unwrap();
        let mut forged = AnnouncePacket::build(
            attacker,
            &attacker_dest,
            crate::handlers::past_stamp(0x11),
            b"",
        );
        forged.destination_hash = victim_dest.hash;
        forged.name_hash = victim_dest.name_hash;
        forged.hops = 1;
        forged.transport_id = Some([0xEE; ADDRESS_LEN]);
        // Переподписываем — иначе тест ловил бы битую подпись, а не адрес.
        let rebuilt = AnnouncePacket::build(attacker, victim_dest, forged.random_hash, b"");
        forged.signature = rebuilt.signature;
        forged
    }

    /// **Гейт A5.** Путь пира, чей PQ-бандл уже подтянут, перехватить нельзя:
    /// адрес пересчитывается из core-ключей визитки и ИЗВЕСТНОГО ML-DSA-ключа,
    /// и с чужими core-ключами не сходится.
    ///
    /// Если этот тест начнёт падать — слим-announce перестал защищать
    /// известные пути, то есть любой сосед сможет молча увести на себя трафик
    /// к проверенному контакту.
    #[test]
    fn known_peer_path_survives_forged_announce() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let victim = PrivateIdentity::generate();
        let attacker = PrivateIdentity::generate();
        let victim_dest =
            Destination::single_input(&victim.public(), "lxmf", &["delivery"]).unwrap();

        // Бандл жертвы уже подтянут (A3b/A4) — на диске bound-запись.
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: victim_dest.hash,
                identity_pub: victim.public().stored_bytes(),
                next_hop: None,
                hops: 1,
                last_seen_ms: clock.unix_ms_i64(),
                prekey: None,
            })
            .unwrap();
        let mut table = PathTable::new();
        warm_up_path_table(clock, &store, &mut table);

        let forged = forge_announce_for(&attacker, &victim_dest);
        // Санити: подпись у подделки безупречна — отвергнуть её может только
        // адресная привязка.
        assert!(forged.verify(None).is_ok());

        assert!(
            handle_incoming_announce(clock, &forged, &mut table, Some(&store)).is_none(),
            "визитка с чужими core-ключами на адрес известного пира обязана быть отвергнута"
        );
        let entry = table.get(&victim_dest.hash).expect("путь жертвы на месте");
        assert!(entry.is_pq_bound(), "PQ-ключ жертвы не потерян");
        assert_eq!(entry.public_identity.to_bytes(), victim.public().to_bytes());
        assert_eq!(entry.transport_id, None, "next_hop не уведён на атакующего");
    }

    /// Обратная сторона той же монеты и **зафиксированная цена слима**: о
    /// незнакомом адресе проверять нечего, визитка принимается как подсказка о
    /// пути. Личность замкнёт PQ-бандл (A4), до тех пор запись core-only и
    /// `identity_hash` наружу не отдаётся.
    #[test]
    fn unknown_peer_announce_is_accepted_as_core_only_hint() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let peer = PrivateIdentity::generate();
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();
        let announce = AnnouncePacket::build(&peer, &dest, crate::handlers::past_stamp(0x22), b"");

        let mut table = PathTable::new();
        let outcome = handle_incoming_announce(clock, &announce, &mut table, Some(&store))
            .expect("визитка незнакомца — валидный путь");
        assert_eq!(outcome.destination_hash, dest.hash);
        assert_eq!(
            outcome.identity_hash, None,
            "проверенной identity ещё нет — правдоподобный не-адрес наружу не отдаём"
        );

        let entry = table.get(&dest.hash).expect("путь записан");
        assert!(!entry.is_pq_bound());
        let row = store.known_dest_get(dest.hash).unwrap().expect("persist");
        assert!(!row.is_pq_bound());
    }

    /// Регрессия A2/A4 на живом пути приёма: визитка проверенного пира
    /// освежает путь и **не понижает** его identity — иначе узел качал бы
    /// 6.9 КБ бандла после каждого announce.
    #[test]
    fn known_peer_announce_refreshes_path_without_losing_pq_key() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let peer = PrivateIdentity::generate();
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: dest.hash,
                identity_pub: peer.public().stored_bytes(),
                next_hop: None,
                hops: 0,
                last_seen_ms: clock.unix_ms_i64(),
                prekey: Some(min_store::known_dest::PeerPrekey {
                    x25519_pub: [7u8; 32],
                    mlkem_ek: vec![7u8; 1568],
                    valid_until: 1_800_000_000,
                }),
            })
            .unwrap();
        let mut table = PathTable::new();
        warm_up_path_table(clock, &store, &mut table);

        let mut announce =
            AnnouncePacket::build(&peer, &dest, crate::handlers::past_stamp(0x33), b"");
        announce.hops = 2;
        let outcome = handle_incoming_announce(clock, &announce, &mut table, Some(&store))
            .expect("подлинная визитка известного пира принимается");
        assert_eq!(
            outcome.identity_hash,
            Some(dest.identity_hash),
            "у проверенного пира identity_hash есть и это адресный хеш"
        );

        let entry = table.get(&dest.hash).expect("путь");
        assert_eq!(entry.hops, 2, "путевые поля освежились");
        assert!(entry.is_pq_bound(), "PQ-ключ пережил визитку");
        let row = store.known_dest_get(dest.hash).unwrap().expect("persist");
        assert!(row.is_pq_bound());
        assert_eq!(
            row.prekey.map(|p| p.mlkem_ek),
            Some(vec![7u8; 1568]),
            "офлайн пре-ключ из бандла не стёрт визиткой с prekey_len = 0"
        );
    }

    /// `ANNOUNCE-REBINDS-ROUTE-FOR-CORE-ONLY-PEER`. Остаток закрытой
    /// `ANNOUNCE-CORE-ONLY-REBINDS-IDENTITY`: та закрыла КЛЮЧИ на обоих
    /// носителях, а МАРШРУТ остался сменяемым. У пира, известного только по
    /// core-ключу, `bound_identity` даёт `None` ⇒ адресная сверка в
    /// `AnnouncePacket::verify` не выполняется вовсе, и визитка с чужими
    /// core-ключами на тот же адрес доезжала до `known_dest_upsert` и
    /// `PathTable::record_at`, переставляя `next_hop` на атакующего.
    ///
    /// Цена ровно та и не больше: ключи не подменяются (тест
    /// `core_only_announce_never_rebinds_a_known_identity` в `min-path`),
    /// поэтому это DoS-по-маршруту, а не подмена личности.
    #[test]
    fn core_only_peer_route_is_not_rebound_by_foreign_core_key() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let victim = PrivateIdentity::generate();
        let attacker = PrivateIdentity::generate();
        let victim_dest =
            Destination::single_input(&victim.public(), "lxmf", &["delivery"]).unwrap();

        // Сцена: пир известен ТОЛЬКО по core-ключу — PQ-бандл ещё не подтянут.
        // Это штатное состояние после слима A5, а не редкий угол.
        let mut honest = AnnouncePacket::build(
            &victim,
            &victim_dest,
            crate::handlers::past_stamp(0x01),
            b"honest",
        );
        honest.hops = 1;
        honest.transport_id = Some([0xAA; ADDRESS_LEN]);
        let mut table = PathTable::new();
        assert!(
            handle_incoming_announce(clock, &honest, &mut table, Some(&store)).is_some(),
            "предусловие: честная визитка принята, путь заведён"
        );
        let seeded = table.get(&victim_dest.hash).expect("путь заведён");
        assert!(
            !seeded.is_pq_bound(),
            "предусловие сцены: запись core-only — иначе тест меряет уже закрытый гейт A5"
        );
        assert_eq!(
            seeded.transport_id,
            Some([0xAA; ADDRESS_LEN]),
            "предусловие: маршрут ведёт через честный релей"
        );

        // Подделка: чужие core-ключи на тот же адрес, честная самоподпись,
        // метка эмиссии ВЫШЕ честной — правило повторов её не отсеет, то есть
        // отвергнуть её может только привязка ключа к адресу.
        let forged = forge_announce_for(&attacker, &victim_dest);
        assert!(forged.verify(None).is_ok(), "подпись подделки безупречна");
        assert_eq!(
            forged.transport_id,
            Some([0xEE; ADDRESS_LEN]),
            "заготовка: подделка называет СВОЙ next_hop"
        );

        assert!(
            handle_incoming_announce(clock, &forged, &mut table, Some(&store)).is_none(),
            "визитка с чужим core-ключом на занятый адрес обязана быть отвергнута"
        );
        let entry = table.get(&victim_dest.hash).expect("путь жертвы на месте");
        assert_eq!(
            entry.transport_id,
            Some([0xAA; ADDRESS_LEN]),
            "маршрут в RAM уведён на атакующего"
        );
        assert_eq!(
            entry.public_identity.to_bytes(),
            victim.public().to_bytes(),
            "ключ жертвы на месте (закрыто ранее — контроль сцены)"
        );
        let row = store
            .known_dest_get(victim_dest.hash)
            .unwrap()
            .expect("persist");
        assert_eq!(
            row.next_hop,
            Some([0xAA; ADDRESS_LEN]),
            "маршрут на диске уведён на атакующего"
        );
    }

    /// **Контрольная рука** к тесту выше. Штатный сценарий, ради которого
    /// core-only визитке вообще разрешено трогать путь (`min-path/src/lib.rs`,
    /// комментарий `ANNOUNCE-CORE-ONLY-REBINDS-IDENTITY`): после слима A5
    /// визитка ВСЕГДА core-only, значит для пира, чей бандл ещё не подтянут,
    /// она — единственный источник маршрута. Пир переехал / сменил релей ⇒
    /// `next_hop` обязан поехать за ним.
    ///
    /// Без этой руки зелёный тест выше не отличает «закрыли подмену» от
    /// «выключили обновление пути вообще».
    #[test]
    fn core_only_peer_route_still_follows_its_own_next_announce() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let peer = PrivateIdentity::generate();
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();

        let mut first =
            AnnouncePacket::build(&peer, &dest, crate::handlers::past_stamp(0x01), b"peer");
        first.hops = 1;
        first.transport_id = Some([0xAA; ADDRESS_LEN]);
        let mut table = PathTable::new();
        assert!(
            handle_incoming_announce(clock, &first, &mut table, Some(&store)).is_some(),
            "предусловие: первая визитка принята"
        );
        assert!(
            !table.get(&dest.hash).unwrap().is_pq_bound(),
            "предусловие сцены: запись core-only"
        );

        // Тот же пир, тот же core-ключ, метка эмиссии выше, ДРУГОЙ релей.
        let mut moved =
            AnnouncePacket::build(&peer, &dest, crate::handlers::past_stamp(0x21), b"peer");
        moved.hops = 3;
        moved.transport_id = Some([0xBB; ADDRESS_LEN]);
        assert!(
            handle_incoming_announce(clock, &moved, &mut table, Some(&store)).is_some(),
            "штатное обновление пути сломано: свою же визитку пир протолкнуть не может"
        );

        let entry = table.get(&dest.hash).expect("путь");
        assert_eq!(
            entry.transport_id,
            Some([0xBB; ADDRESS_LEN]),
            "RAM: маршрут обязан поехать за пиром"
        );
        assert_eq!(entry.hops, 3, "RAM: hops освежились");
        let row = store.known_dest_get(dest.hash).unwrap().expect("persist");
        assert_eq!(
            row.next_hop,
            Some([0xBB; ADDRESS_LEN]),
            "диск: маршрут обязан поехать за пиром"
        );
        assert_eq!(row.hops, 3, "диск: hops освежились");
    }

    /// **Вторая контрольная рука, к самому лечению.** Привязка ключа к слоту
    /// делает непроверенную запись несменяемой, и это уже было замечено:
    /// документированный выход — `ANNOUNCE-A5-COREONLY-TOFU`
    /// (`Store::known_dest_forget_unverified` + `PathTable::remove` по
    /// доказательству `PqBundleError::AddressMismatch`, `node.rs`). Пока он
    /// чистит ОБА носителя, слот открывается следующей визитке и сеть
    /// сходится.
    ///
    /// Если эта рука покраснеет, лечение выше заперло пира до истечения TTL —
    /// то есть заменило DoS-по-маршруту на DoS-по-адресу.
    #[test]
    fn route_pin_is_released_by_the_documented_tofu_forget() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let victim = PrivateIdentity::generate();
        let squatter = PrivateIdentity::generate();
        let victim_dest =
            Destination::single_input(&victim.public(), "lxmf", &["delivery"]).unwrap();

        // Слот занял НЕ тот, кому адрес принадлежит (TOFU-первопроходец).
        let squat = forge_announce_for(&squatter, &victim_dest);
        let mut table = PathTable::new();
        assert!(
            handle_incoming_announce(clock, &squat, &mut table, Some(&store)).is_some(),
            "предусловие: о свободном адресе проверять нечего, визитка принята"
        );
        assert_eq!(
            table.get(&victim_dest.hash).unwrap().transport_id,
            Some([0xEE; ADDRESS_LEN]),
            "предусловие: слот занят захватчиком"
        );

        // Настоящий владелец в этот момент протолкнуться не может — так и
        // задумано, иначе привязки не существует.
        let mut honest = AnnouncePacket::build(
            &victim,
            &victim_dest,
            crate::handlers::past_stamp(0x21),
            b"honest",
        );
        honest.transport_id = Some([0xAA; ADDRESS_LEN]);
        assert!(
            handle_incoming_announce(clock, &honest, &mut table, Some(&store)).is_none(),
            "предусловие: пока слот занят, чужой core-ключ его не сменяет"
        );

        // Бандл приехал и не сошёлся с адресом — доказательство ошибки.
        // Ровно то, что делает `node.rs` на `PqBundleError::AddressMismatch`.
        assert!(
            store
                .known_dest_forget_unverified(victim_dest.hash)
                .unwrap(),
            "непроверенная строка обязана удаляться — иначе схождения нет"
        );
        assert!(table.remove(&victim_dest.hash), "RAM-зеркало тоже очищено");

        // Слот открыт: следующая визитка заводит адрес заново.
        assert!(
            handle_incoming_announce(clock, &honest, &mut table, Some(&store)).is_some(),
            "после документированного забывания слот обязан открыться"
        );
        assert_eq!(
            table.get(&victim_dest.hash).unwrap().transport_id,
            Some([0xAA; ADDRESS_LEN]),
            "сеть сошлась на настоящем владельце"
        );
        let row = store
            .known_dest_get(victim_dest.hash)
            .unwrap()
            .expect("persist");
        assert_eq!(row.next_hop, Some([0xAA; ADDRESS_LEN]));
        assert_eq!(
            row.identity_pub,
            victim.public().to_bytes().to_vec(),
            "и ключ в строке теперь принадлежит владельцу адреса"
        );
    }
}

#[cfg(test)]
mod pq_binding_gate_tests {
    //! `INBOUND-VERIFIED-DOES-NOT-REQUIRE-PQ-BINDING`: `verified` шунтировал
    //! гейт удержания целиком, и купить его можно было без единого PQ-байта.
    //!
    //! `min_lxmf::verify` сверяет `lxmf_source_hash(pub) == source_hash`, а
    //! `PublicIdentity::hash()` у записи без ML-DSA считается по одним
    //! core-ключам. Значит адрес, ВЫВЕДЕННЫЙ из core-only-вида собственных
    //! ключей, самосогласован: слим-визитка на него принимается (адрес
    //! визитки с её же ключами не сверяется — `slim_announce_tests`), и LXMF
    //! с этим `source_hash` проходит `verify`. Дальше открывались все
    //! verified-гейтед стоки — inbox, sealed-спул, диспетчер group-meta, — а
    //! ответить такому псевдониму мы не смогли бы никогда (привязка упала бы
    //! `AddressMismatch`): односторонний «проверенный» канал внутрь.
    use super::*;
    use min_identity::{Destination, PrivateIdentity, PublicIdentity};

    /// Заголовок LXMF-wire: `dest ‖ src ‖ signature`. В `min-lxmf` он
    /// `pub(crate)`, поэтому складывается здесь из двух публичных констант,
    /// а не пишется числом.
    const LXMF_HEADER_LEN: usize = min_lxmf::DESTINATION_LEN * 2 + min_lxmf::SIGNATURE_LEN;

    /// Псевдоним: адрес = `lxmf.delivery` от core-only вида ключей `att`.
    /// Приватного ключа тут ровно один — тот же, — поэтому подпись под таким
    /// адресом сходится, а PQ-половины у адреса нет по построению.
    fn core_only_alias(att: &PrivateIdentity) -> (PublicIdentity, Destination) {
        let core = att.public().to_bytes();
        let core_only = PublicIdentity::from_bytes(&core[..]).expect("core-only 64B");
        assert!(
            !core_only.is_pq_bound(),
            "предусловие сцены: псевдоним обязан быть НЕ привязан"
        );
        let dest = Destination::single_input(&core_only, "lxmf", &["delivery"]).unwrap();
        (core_only, dest)
    }

    /// Подписанный wire, чей `source_hash` подменён на `claimed_source`, а
    /// подпись **пересчитана честно** ключом `att` — тот же приём, что у
    /// `forge_announce_for`: тест обязан ловить адресную привязку, а не
    /// битую подпись.
    fn wire_claiming_source(
        att: &PrivateIdentity,
        dest: [u8; ADDRESS_LEN],
        claimed_source: [u8; ADDRESS_LEN],
        ts: f64,
        body: &[u8],
    ) -> Vec<u8> {
        let mut wire = min_lxmf::build(att, dest, ts, body);
        let src_at = min_lxmf::DESTINATION_LEN;
        let sig_at = min_lxmf::DESTINATION_LEN * 2;
        wire[src_at..sig_at].copy_from_slice(&claimed_source);
        let payload = min_lxmf::signed_payload(&wire[LXMF_HEADER_LEN..])
            .expect("payload разбирается")
            .into_owned();
        let mut hashed_part = Vec::with_capacity(sig_at + payload.len());
        hashed_part.extend_from_slice(&wire[..sig_at]);
        hashed_part.extend_from_slice(&payload);
        let message_hash = min_identity::full_hash(&hashed_part);
        let mut signed_part = hashed_part;
        signed_part.extend_from_slice(&message_hash);
        wire[sig_at..LXMF_HEADER_LEN].copy_from_slice(&att.sign(&signed_part));
        wire
    }

    /// Сцена целиком: визитка псевдонима принята узлом, письмо от него
    /// самосогласовано. Проходит ли оно — и есть предмет теста.
    fn feed_alias_message(hold_gate_scene: bool) -> (DataOutcome, PathTable) {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let me = PrivateIdentity::generate();
        let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();

        let att = PrivateIdentity::generate();
        let (core_only, alias_dest) = core_only_alias(&att);
        // Привязанный контроль: тот же отправитель, но на СВОЁМ (bound)
        // адресе и с полной визиткой в таблице.
        let bound_dest = Destination::single_input(&att.public(), "lxmf", &["delivery"]).unwrap();

        let mut table = PathTable::new();
        let (source_dest, source_pub) = if hold_gate_scene {
            let announce = min_packet::AnnouncePacket::build(
                &att,
                &alias_dest,
                crate::handlers::past_stamp(0x44),
                b"",
            );
            assert!(
                handle_incoming_announce(clock, &announce, &mut table, Some(&store)).is_some(),
                "самосогласованная слим-визитка принимается как подсказка о пути"
            );
            (alias_dest.hash, core_only)
        } else {
            let announce = min_packet::AnnouncePacket::build(
                &att,
                &bound_dest,
                crate::handlers::past_stamp(0x45),
                b"",
            );
            table.record(&announce, att.public());
            (bound_dest.hash, att.public())
        };

        let entry = table.get(&source_dest).expect("путь отправителя поднят");
        assert_eq!(
            entry.public_identity.is_pq_bound(),
            !hold_gate_scene,
            "предусловие сцены: привязка у записи ровно та, которую сцена обещает"
        );

        let wire = wire_claiming_source(&att, my_lxmf.hash, source_dest, 1700.0, b"alias body");
        // **Прибор посылки**: письмо самосогласовано — подпись и адрес
        // сходятся отдельным вызовом. Без этого тест мог бы зеленеть на
        // битой подписи и ничего не говорить о привязке.
        let parsed = min_lxmf::parse(&wire).expect("wire разбирается");
        min_lxmf::verify(&parsed, &source_pub, &wire)
            .expect("предусловие сцены: min_lxmf::verify сходится на этом отправителе");

        let (data, mut pairs) = under_test_pair(&me, my_lxmf.hash, source_dest, &wire);
        let out = handle_incoming_data_paired(
            clock,
            &data,
            &me,
            &my_lxmf.hash,
            None,
            &table,
            Some(&store),
            true,
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        (out, table)
    }

    #[test]
    fn self_consistent_core_only_alias_does_not_buy_verified() {
        let (out, _) = feed_alias_message(true);
        assert!(
            out.needs_bundle.is_some(),
            "core-only псевдоним обязан быть придержан до привязки: подпись \
             сходится, но адрес не коммитит к PQ-ключу"
        );
        assert!(
            out.lxmf.is_none(),
            "наверх непроверенный псевдоним не отдаётся"
        );
        assert!(
            out.proofs.is_empty(),
            "proof'а быть не может: сообщение не принято"
        );
    }

    /// Положительный контроль на той же сцене: гейт закрылся не для всех.
    /// Привязанный отправитель с той же подписью проходит, значит красное в
    /// тесте выше — про PQ-привязку, а не про сломанный приём вообще.
    #[test]
    fn pq_bound_sender_is_still_verified() {
        let (out, _) = feed_alias_message(false);
        let lxmf = out.lxmf.expect("привязанный отправитель принимается");
        assert!(lxmf.verified, "подпись привязанного отправителя проверена");
        assert_eq!(lxmf.content, b"alias body");
        assert!(
            out.needs_bundle.is_none(),
            "бандл тянуть не за чем — он уже привязан"
        );
        // Их ДВА, и это не описка: транспортный (`ProofKind::Packet`) и
        // LXMF-овый (`ProofKind::Lxmf`) уходят парой — ровно так, как их
        // оставил фикс `PROOF-SENT-BEFORE-SIGNATURE-CHECK`, перенёсший обоих
        // за проверку подписи, не тронув их числа.
        assert_eq!(
            out.proofs.len(),
            2,
            "принятому сообщению уходит пара proof'ов: транспортный и LXMF-овый"
        );
    }
}

#[cfg(test)]
mod pair_ack_tests {
    //! TASK-170 §3.3: a single pair ack travels open — it holds no secret —
    //! and is surfaced and proved by nothing: the ack is the answer, and no
    //! sender waits for its delivery.
    use super::*;
    use min_identity::{Destination, PrivateIdentity};

    #[test]
    fn a_single_pair_ack_is_surfaced_without_a_proof() {
        let me = PrivateIdentity::generate();
        let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let ack = min_crypto::pair_envelope::pair_ack(&[0x42u8; 32]);
        let take = |token: Vec<u8>, context: u8| {
            let data = min_packet::DataPacket::new(my_lxmf.hash, token, context);
            handle_incoming_data(
                Clock::real(),
                &data,
                &me,
                &my_lxmf.hash,
                None,
                &PathTable::new(),
                None,
                true,
                &no_stamp_gate(),
                &mut NonceTracker::new(),
            )
        };
        let out = take(ack.to_vec(), min_packet::CONTEXT_PAIR_ACK);
        assert_eq!(out.pair_ack.as_deref(), Some(&ack[..]));
        assert!(out.proofs.is_empty(), "an ack is not proved");
        assert!(out.lxmf.is_none());
        // Live control: the same bytes under another context are no ack.
        assert_eq!(take(ack.to_vec(), min_packet::CONTEXT_NONE).pair_ack, None);
        // §8: an ack inside a classic-shaped envelope is not taken.
        let sealed = classic_shaped(ack.len());
        assert_ne!(
            take(sealed, min_packet::CONTEXT_PAIR_ACK)
                .pair_ack
                .as_deref(),
            Some(&ack[..])
        );
    }
}

#[cfg(test)]
mod pair_envelope_receive_tests {
    //! TASK-170 §5: a one-packet envelope under an inbound pair — opened
    //! only under a live pair, only for its sender, spent once like any
    //! single packet. A classic envelope opens nothing (§8).
    use super::*;
    use min_identity::{Destination, PrivateIdentity};
    use min_ratchet::pair_registry::{InboundPair, SenderTrust};

    const NOW_S: u64 = 1_800_000_000;
    const SEED: [u8; 32] = [0x5A; 32];

    struct Scene {
        alice: PrivateIdentity,
        alice_lxmf: Destination,
        bob: PrivateIdentity,
        bob_lxmf: Destination,
        table: PathTable,
        store: min_store::Store,
        registry: PairRegistry,
        nonces: NonceTracker,
    }

    impl Scene {
        fn new() -> Self {
            let alice = PrivateIdentity::generate();
            let alice_lxmf =
                Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
            let bob = PrivateIdentity::generate();
            let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
            let mut table = PathTable::new();
            table.record(
                &AnnouncePacket::build(&alice, &alice_lxmf, past_stamp(0x11), b""),
                alice.public(),
            );
            Self {
                alice,
                alice_lxmf,
                bob,
                bob_lxmf,
                table,
                store: min_store::Store::open_in_memory().unwrap(),
                registry: PairRegistry::default(),
                nonces: NonceTracker::new(),
            }
        }

        fn hold_pair(&mut self, seed: [u8; 32], sender: [u8; ADDRESS_LEN], expires_at: u64) {
            self.registry.accept_inbound(
                InboundPair {
                    sender,
                    seed: Zeroizing::new(seed),
                    established_at: NOW_S - 60,
                    expires_at,
                    trust: SenderTrust::Contact,
                    last_used: NOW_S - 60,
                },
                NOW_S - 60,
            );
        }

        fn message(&self, body: &str) -> Vec<u8> {
            min_lxmf::build_with_ttl(
                &self.alice,
                self.bob_lxmf.hash,
                NOW_S as f64,
                body.as_bytes(),
                None,
            )
        }

        fn under_pair(&self, seed: [u8; 32], body: &str) -> DataPacket {
            let token =
                min_crypto::pair_envelope::seal(&self.bob.public(), &seed, &self.message(body));
            DataPacket::new(self.bob_lxmf.hash, token, min_packet::CONTEXT_NONE)
        }

        /// A token in the retired classic layout (§8): an ephemeral key, the
        /// suite tag, a nonce, the body and a tag, sealed under no pair. The
        /// classic sealer is gone, so random bytes of that shape stand in.
        fn classic(&self, body: &str) -> DataPacket {
            DataPacket::new(
                self.bob_lxmf.hash,
                classic_shaped(self.message(body).len()),
                min_packet::CONTEXT_NONE,
            )
        }

        fn take(&mut self, data: &DataPacket) -> DataOutcome {
            handle_incoming_data_paired(
                Clock::virtual_paused(NOW_S * 1000),
                data,
                &self.bob,
                &self.bob_lxmf.hash,
                None,
                &self.table,
                Some(&self.store),
                true,
                &no_stamp_gate(),
                &mut self.nonces,
                Some(&mut self.registry),
            )
        }
    }

    #[test]
    fn an_envelope_under_a_live_pair_delivers_its_senders_message() {
        let mut scene = Scene::new();
        let sender = scene.alice_lxmf.hash;
        scene.hold_pair(SEED, sender, NOW_S + 3600);
        let out = scene.take(&scene.under_pair(SEED, "под парой"));
        let lxmf = out.lxmf.expect("delivered");
        assert_eq!(lxmf.content, "под парой".as_bytes());
        assert!(lxmf.verified);
        assert!(!out.proofs.is_empty(), "a verified message is proved");
        assert_eq!(out.pair_envelope, Some(PairCounter::EnvelopeOpened));
        let id = min_crypto::pair_envelope::pair_id(&SEED);
        assert_eq!(scene.registry.inbound(&id).unwrap().last_used, NOW_S);
    }

    #[test]
    fn an_envelope_from_a_source_other_than_the_pairs_sender_is_dropped() {
        let mut scene = Scene::new();
        scene.hold_pair(SEED, [0xCC; ADDRESS_LEN], NOW_S + 3600);
        let out = scene.take(&scene.under_pair(SEED, "чужой пары"));
        assert!(out.lxmf.is_none());
        assert!(out.proofs.is_empty());
        assert_eq!(out.pair_envelope, Some(PairCounter::EnvelopeSourceMismatch));
    }

    #[test]
    fn an_envelope_under_an_expired_or_unknown_pair_is_dropped_and_counted() {
        let mut scene = Scene::new();
        let sender = scene.alice_lxmf.hash;
        scene.hold_pair(SEED, sender, NOW_S);
        let expired = scene.take(&scene.under_pair(SEED, "истекла"));
        assert!(expired.lxmf.is_none());
        assert!(expired.proofs.is_empty());
        assert_eq!(
            expired.pair_envelope,
            Some(PairCounter::EnvelopeUnknownPair)
        );

        let unknown = scene.take(&scene.under_pair([0x77; 32], "не держим"));
        assert!(unknown.lxmf.is_none());
        assert_eq!(
            unknown.pair_envelope,
            Some(PairCounter::EnvelopeUnknownPair)
        );
    }

    /// TASK-231: a receiver that holds no pair at all — it restarted and
    /// lost them — still names an envelope under a pair it lost; before,
    /// such an envelope fell through as "not a pair" and the counter of
    /// lost pairs stayed at zero on exactly the node that lost them.
    #[test]
    fn an_envelope_with_no_pair_held_at_all_is_counted_as_unknown() {
        let mut scene = Scene::new();
        assert_eq!(scene.registry.inbound_len(), 0);
        let out = scene.take(&scene.under_pair(SEED, "пары нет"));
        assert!(out.lxmf.is_none());
        assert!(out.proofs.is_empty());
        assert_eq!(out.pair_envelope, Some(PairCounter::EnvelopeUnknownPair));
    }

    #[test]
    fn a_replayed_envelope_is_not_delivered_again_and_its_proof_is_resent() {
        let mut scene = Scene::new();
        let sender = scene.alice_lxmf.hash;
        scene.hold_pair(SEED, sender, NOW_S + 3600);
        let data = scene.under_pair(SEED, "один раз");
        assert!(scene.take(&data).lxmf.is_some());
        let again = scene.take(&data);
        assert!(again.lxmf.is_none(), "a replay delivers nothing");
        assert!(
            !again.proofs.is_empty(),
            "the proof of a proven packet is resent"
        );
    }

    /// §8: the classic envelope is retired; a packet sealed with it is
    /// dropped unproved even while the sender holds a live pair.
    #[test]
    fn a_classic_packet_is_dropped_while_pairs_are_held() {
        let mut scene = Scene::new();
        let sender = scene.alice_lxmf.hash;
        scene.hold_pair(SEED, sender, NOW_S + 3600);
        let out = scene.take(&scene.classic("классика"));
        assert!(out.lxmf.is_none());
        assert!(out.proofs.is_empty());
        // Live control: the same message under the pair is delivered.
        assert!(scene
            .take(&scene.under_pair(SEED, "классика"))
            .lxmf
            .is_some());
    }

    /// §8, the other half: a node holding no pair at all drops a classic
    /// packet too. TASK-231: it reaches the pair open like any other node,
    /// so the packet counts as under a pair it does not hold.
    #[test]
    fn a_classic_packet_is_dropped_by_a_node_holding_no_pairs() {
        let mut scene = Scene::new();
        assert_eq!(scene.registry.inbound_len(), 0, "scene: no pair held");
        let out = scene.take(&scene.classic("классика"));
        assert!(out.lxmf.is_none());
        assert!(out.proofs.is_empty());
        assert_eq!(out.pair_envelope, Some(PairCounter::EnvelopeUnknownPair));
        // Live control: the scene delivers once the pair is held.
        let sender = scene.alice_lxmf.hash;
        scene.hold_pair(SEED, sender, NOW_S + 3600);
        assert!(scene
            .take(&scene.under_pair(SEED, "классика"))
            .lxmf
            .is_some());
    }
}

#[cfg(test)]
mod spool_seal_overhead_tests {
    use super::SPOOL_SEAL_OVERHEAD;
    use min_identity::{PrivateIdentity, ADDRESS_LEN};

    /// The flood guard weighs a row by its payload plus
    /// [`SPOOL_SEAL_OVERHEAD`]: the constant is what sealing a typical row
    /// actually adds — a DM with one attachment, the shape the measurement
    /// was taken on — so the byte budget holds on disk.
    #[test]
    fn the_seal_overhead_is_what_a_sealed_row_costs() {
        let me = PrivateIdentity::generate();
        let name = "big0.bin".to_string();
        let data = vec![0x42; 512 * 1024];
        let content = b"vlozhenie".to_vec();
        let attachment = data.len();
        let rec = crate::spool::SpoolRecord {
            source_hash: [0x5A; ADDRESS_LEN],
            title: None,
            content,
            received_at: 1_700_000_000_000,
            ttl_secs: None,
            reply_quote: None,
            lxmf_timestamp: 1_700_000_000.0,
            image: None,
            file: Some((name, data)),
            msg_hash: Some([0x77; min_identity::TRUNCATED_HASH_LEN]),
        };
        let sealed = crate::spool::seal_to_self(&me, &rec).unwrap();
        // The frame of the doc comment: the sealed row less the attachment
        // alone (the rest of the payload is counted in by the guard too, so
        // the constant errs on the safe side by those few bytes).
        assert_eq!(sealed.len() - attachment, SPOOL_SEAL_OVERHEAD);
    }
}
