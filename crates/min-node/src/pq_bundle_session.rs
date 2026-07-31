//! ANNOUNCE-A3b: подтяжка PQ-бандла пира по установленному Link'у.
//!
//! A3a дал кодек и самопроверку бандла (`min_ratchet::pq_bundle`), но ни одного
//! байта на провод. Здесь — проводка: **запрос → ответ Resource'ом → привязка
//! проверенного ключа к записи о пире**. Разбор — `plans/announce-redesign.md`
//! §6.2/§6.3.
//!
//! ## Форма обмена
//!
//! ```text
//! Alice                                            Bob
//!   │  LinkRequest ──────────────────────────────────▶   классический Link
//!   │  ◀──────────────────────────────────── LinkProof   (X25519+Ed25519)
//!   │  запрос 26 Б, ctx = CONTEXT_PQ_BUNDLE_REQ ────▶   «дай бандл адреса X»
//!   │  ◀───────────────── бандл 6915 Б Resource'ом      (чанки + ARQ)
//!   │  verify против адреса X (S8c) → persist
//! ```
//!
//! Запрос и ответ едут РАЗНЫМИ путями намеренно: 26 Б влезают в один
//! Link-пакет, 6915 Б — нет (на BLE это 39 фрагментов, и потеря любого убила бы
//! всю передачу; ровно эту болезнь A3 и лечит). `min-resource` (R0..R4d) уже
//! даёт чанки с ретраями поверх Link'а, поэтому новой транспортной подсистемы
//! не заводим.
//!
//! ## Почему это безопасно без дополнительной аутентификации Link'а
//!
//! Бандл самопроверяем: `verify` пересчитывает адрес из присланного ML-DSA-ключа
//! и сверяет с тем, который **назвал проверяющий**. Значит подсунуть чужой
//! ключевой материал нельзя ни с Link'а к другому пиру, ни MITM'ом посередине —
//! отказ наступает по адресной привязке, а не по доверию к каналу. Отсюда и
//! структура состояния: [`BundlePull`] помнит, ЧЕЙ бандл мы ждём на этом
//! link_id, и без этой памяти принять ответ попросту нечем.
//!
//! ## Когда подтяжка запускается (A4)
//!
//! A3b дал механизм и явную команду (`NodeCommand::RequestPqBundle`); A4
//! добавил триггер — [`pq_readiness`]. Правило одно на обе стороны: **secure-
//! сессия только с ПРОВЕРЕННОЙ личностью**, а непроверенная — повод подтянуть
//! бандл, а не отказать.
//!
//! - **Отправитель** — `node::begin_secure_establish`: перед подъёмом сессии
//!   спрашиваем готовность адресата; `NeedsBundle` ⇒ сперва подтяжка, handshake
//!   после успешной проверки (resume по `PqBundleBound`).
//! - **Отвечающий** — арм ratchet-пакета в `node_loop`: `BUNDLE_REQUEST`
//!   называет адрес инициатора, и это первый момент, когда мы знаем, КТО с нами
//!   говорит. Непроверенная личность ⇒ снимаем `PendingResponder`, тянем бандл и
//!   не отвечаем; повтор запроса (SIM-FIND-6, ~1 с) застанет нас готовыми.
//!
//! Вторая половина не симметрия ради симметрии: подпись входящего сверяется
//! через `min_lxmf::lxmf_source_hash`, который выводится из ПОЛНОЙ identity
//! отправителя. У core-only пересчитать её нельзя ⇒ `verified = false` ⇒ SEC-5
//! срезает тело, и сообщение приходит пустым.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_packet::CONTEXT_PQ_BUNDLE_REQ;
use min_path::{PathEntry, PathTable};
use min_ratchet::pq_bundle::{
    encode_bundle_request, encode_split_bundle_request, PqBundle, PqBundleError, PqBundlePartA,
    PqBundlePartB, PqBundleWant, FRESHNESS_LEN, PQ_BUNDLE_PART_A_PREFIX, PQ_BUNDLE_PART_A_WIRE_LEN,
    PQ_BUNDLE_PART_B_PREFIX, PQ_BUNDLE_PART_B_WIRE_LEN, PQ_BUNDLE_PREFIX, PQ_BUNDLE_WIRE_LEN,
};
use min_ratchet::pqxdh::MLKEM1024_EK_LEN;
use thiserror::Error;

use crate::events::LinkRole;

/// Сколько живёт одна попытка подтяжки **без признаков жизни**. Одно окно на
/// обе фазы: снаружи это единая операция «получить ключи пира», и разбивать её
/// на два таймера значило бы врать про два разных отказа там, где исход один —
/// ключей нет.
///
/// 30 с покрывают LP (10 с в [`crate::node`]-таймерах) плюс передачу ~6.9 КБ
/// Resource'ом с ретраями на медленном линке.
///
/// `SIM-FIND-13-S3`: отсчёт идёт от последнего ПРОГРЕССА, не от начала. Прежняя
/// стена по `created_at` убивала передачу, которая исправно шла: замер той же
/// сцены дал 60 таких смертей на прогон при средней собранности 34% — и
/// следующая попытка начинала те же 17 part'ов с нуля. Ждать по молчанию
/// самоограничивающе: ARQ Resource'а сам сдаётся после `MAX_RETRIES` окон, и
/// тогда тишина наступает естественным образом.
pub const PQ_BUNDLE_PULL_TTL: Duration = Duration::from_secs(30);

/// `SIM-FIND-13-S3`: жёсткий потолок жизни одной попытки — на случай, если
/// «прогресс» идёт, а сборка не сходится (порченые part'ы, злонамеренный пир,
/// шлющий байты бесконечно). Без потолка попытка по молчанию не истекает
/// никогда, а слот подтяжки к этому пиру занят (идемпотентность
/// `initiate_bundle_pull`).
///
/// 120 с = 4 окна: пробный подъём TTL до этого значения (A5, до S1/S2) давал
/// −30..45% кадров, то есть цена такого хвоста уже измерена и приемлема.
pub const PQ_BUNDLE_PULL_HARD_TTL: Duration = Duration::from_secs(120);

/// Одна идущая подтяжка бандла, keyed по `link_id` в `node_loop`.
pub struct BundlePull {
    /// Чей бандл ждём. Этот адрес и будет назван в `PqBundle::verify` —
    /// принять «бандл вообще» API не даёт.
    pub peer: [u8; ADDRESS_LEN],
    pub created_at: tokio::time::Instant,
    pub phase: BundlePullPhase,
    /// ANNOUNCE-A5: сохранённый `LinkRequest` подтяжки — чтобы ре-слать его на
    /// announce вернувшегося пира (SIM-FIND-9 для ratchet-LR, здесь то же
    /// самое для LR подтяжки). До A5 путь был редким и жил без ре-send'а;
    /// после слима им начинается КАЖДЫЙ первый контакт, и потерянный LR стоит
    /// целого окна [`PQ_BUNDLE_PULL_TTL`] молчания.
    pub lr_wire: Vec<u8>,
    /// Когда `lr_wire` уходил в эфир последний раз.
    pub last_lr_sent: tokio::time::Instant,
    /// `SIM-FIND-13-S3`: когда по этой подтяжке последний раз пришёл хоть один
    /// байт ответа (ADV либо part). От него, а не от `created_at`, считается
    /// [`PQ_BUNDLE_PULL_TTL`].
    pub last_progress: tokio::time::Instant,
}

/// Фаза подтяжки. Зеркало `PathPhase` в [`crate::node`]: состояние живёт в
/// варианте, а не в паре взаимно-исключающих полей.
pub enum BundlePullPhase {
    /// LR отправлен, ждём `LinkProof` с нашим `link_id`.
    AwaitingLinkProof(Box<crate::link_initiator::PendingLink>),
    /// Link установлен, запрос отправлен, ждём Resource с бандлом.
    ///
    /// `SIM-FIND-13-S3`: запрос хранится, чтобы повторить его. Он весит 26 Б и
    /// был ОДНОРАЗОВЫМ: его потеря стоила целого окна [`PQ_BUNDLE_PULL_TTL`]
    /// молчания, а затем всей подтяжки заново (замер: 23% ушедших запросов не
    /// доходили). Тот же класс, что SIM-FIND-6 для LR и `kp_req` в A5.
    AwaitingBundle {
        req_wire: Vec<u8>,
        last_req_sent: tokio::time::Instant,
        attempts: u32,
    },
}

impl BundlePull {
    /// Попытка мертва: либо тишина дольше [`PQ_BUNDLE_PULL_TTL`], либо жизнь
    /// дольше [`PQ_BUNDLE_PULL_HARD_TTL`] (см. доки констант).
    pub fn expired(&self, now: tokio::time::Instant) -> bool {
        now.saturating_duration_since(self.last_progress) >= PQ_BUNDLE_PULL_TTL
            || now.saturating_duration_since(self.created_at) >= PQ_BUNDLE_PULL_HARD_TTL
    }

    /// Пришли байты ответа — сдвинуть точку отсчёта тишины.
    pub fn note_progress(&mut self, now: tokio::time::Instant) {
        self.last_progress = now;
    }
}

/// ANNOUNCE-A4: что мы знаем о пире перед тем, как шифровать ему тело.
///
/// Различает не «есть запись / нет записи», а **проверена ли личность**. После
/// слима (A5) визитка перестаёт быть самодостаточной: её нельзя пересчитать в
/// адрес, потому что ML-DSA-ключ в неё не входит, — значит core-ключи из неё
/// суть непроверенная подсказка «к такому адресу есть путь». Проверку замыкает
/// бандл (S8c), и до неё secure-сессию поднимать нельзя.
pub enum PqReadiness {
    /// Адрес пересчитывается из известных ключей ⇒ личность доказана.
    Bound(PublicIdentity),
    /// Знаем только core-ключи. Нужен бандл; `PublicIdentity` внутри годится
    /// для классического Link'а, по которому его и запросим.
    NeedsBundle(PublicIdentity),
    /// О пире не известно ничего — сперва путь (`PathRequest`).
    Unknown,
}

/// Решить [`PqReadiness`] по обоим местам, где живёт identity пира: in-RAM
/// `PathTable` и строка `known_destinations` на диске.
///
/// `bound` — доказанное свойство, а не состояние кеша: если проверенная запись
/// нашлась хоть где-то, пир проверен. Порядок иной (RAM, потом диск) значим
/// только для core-only ветки, где свежее — RAM.
pub fn pq_readiness(
    dest: &[u8; ADDRESS_LEN],
    path_table: &PathTable,
    store: &min_store::Store,
) -> PqReadiness {
    let (from_ram, from_disk) = lookup_identity(dest, path_table, Some(store));
    if let Some(id) = bound_of(&from_ram, &from_disk) {
        return PqReadiness::Bound(id);
    }
    match from_ram.or(from_disk) {
        Some(core) => PqReadiness::NeedsBundle(core),
        None => PqReadiness::Unknown,
    }
}

/// ANNOUNCE-A5: проверенная (bound) identity пира, если она у нас уже есть.
///
/// Отдельная от [`pq_readiness`] точка входа нужна приёму announce: там вопрос
/// не «готовы ли мы шифровать», а «есть ли чем проверить адрес в визитке».
/// `store` необязателен — приём announce работает и без хранилища (CLI-режим
/// без persist), тогда авторитет один, in-RAM.
pub fn bound_identity(
    dest: &[u8; ADDRESS_LEN],
    path_table: &PathTable,
    store: Option<&min_store::Store>,
) -> Option<PublicIdentity> {
    let (from_ram, from_disk) = lookup_identity(dest, path_table, store);
    bound_of(&from_ram, &from_disk)
}

/// Оба места, где живёт identity пира: in-RAM `PathTable` и строка
/// `known_destinations`. Одна деривация на двух потребителей — иначе правило
/// «проверено где угодно = проверено» существовало бы двумя копиями.
fn lookup_identity(
    dest: &[u8; ADDRESS_LEN],
    path_table: &PathTable,
    store: Option<&min_store::Store>,
) -> (Option<PublicIdentity>, Option<PublicIdentity>) {
    let from_ram = path_table.get(dest).map(|e| e.public_identity.clone());
    let from_disk = store
        .and_then(|s| s.known_dest_get(*dest).ok().flatten())
        .and_then(|kd| PublicIdentity::from_stored_bytes(&kd.identity_pub).ok());
    (from_ram, from_disk)
}

fn bound_of(
    from_ram: &Option<PublicIdentity>,
    from_disk: &Option<PublicIdentity>,
) -> Option<PublicIdentity> {
    from_ram
        .as_ref()
        .filter(|id| id.is_pq_bound())
        .or_else(|| from_disk.as_ref().filter(|id| id.is_pq_bound()))
        .cloned()
}

/// Peek по context-байту входящего `DataPacket-over-Link`. Mirror
/// `is_ratchet_context` / `is_resource_context`.
pub fn is_pq_bundle_request_context(ctx: u8) -> bool {
    ctx == CONTEXT_PQ_BUNDLE_REQ
}

/// Это payload собранного Resource'а с PQ-бандлом?
///
/// Тег формата (`0xC1`) **плюс точная длина**. Одного тега мало: по тому же
/// Link'у ездит подписанный LXMF-wire, который начинается с `destination_hash`,
/// то есть с равномерно случайного байта — каждое 256-е сообщение выглядело бы
/// «бандлом» и было бы проглочено. Тег здесь опознаёт СВОЁ, а не классифицирует
/// чужое; окончательно чужое отсекает вызывающий, проверяя, что бандл на этом
/// Link'е вообще запрашивали.
pub fn is_pq_bundle_payload(raw: &[u8]) -> bool {
    raw.len() == PQ_BUNDLE_WIRE_LEN && raw.first() == Some(&PQ_BUNDLE_PREFIX)
}

/// Запечатать запрос бандла для отправки `DataPacket::new_for_link(link_id,
/// payload, CONTEXT_PQ_BUNDLE_REQ)`. `role` — НАША роль в Link'е (`tx_dir`
/// анти-отражение, как у ratchet-обёртки).
pub fn seal_request(
    wanted: &[u8; ADDRESS_LEN],
    link_id: &[u8; 16],
    role: LinkRole,
    link_key: &[u8; 64],
) -> Vec<u8> {
    min_crypto::seal_link(
        link_key,
        link_id,
        role.tx_dir(),
        0,
        &encode_bundle_request(wanted),
    )
}

/// Собрать бандл О СЕБЕ для отправки в ответ. `freshness` даёт вызывающий
/// (node_loop: `generate_random_hash()`) — как и у announce, RNG живёт на слое
/// узла, а не в кодеке.
pub fn build_own_bundle(
    me: &PrivateIdentity,
    my_dest: &Destination,
    mlkem_prekey: &[u8; MLKEM1024_EK_LEN],
    freshness: [u8; FRESHNESS_LEN],
) -> Vec<u8> {
    PqBundle::build(me, my_dest, mlkem_prekey, freshness).to_bytes()
}

// ─────────── SIM-FIND-13 S4: тот же шов, но по частям ───────────
//
// Кодек и мотивация — `min_ratchet::pq_bundle`. Здесь только узловая половина:
// чем опознать часть на приёме, как её попросить и куда положить.
//
// Порядок задан не удобством, а тем, КОГДА нужна каждая половина: часть А
// делает адрес проверяемым и нужна ПРЯМО СЕЙЧАС (без неё не поднять сессию),
// часть Б нужна только при уходе адресата в офлайн — но тянуть её можно
// исключительно у ПРИСУТСТВУЮЩЕГО пира. Отсюда «А сразу, Б в фоне, пока Link
// ещё жив», а не «Б по требованию».

/// Это payload собранного Resource'а с частью А? Тег **плюс** точная длина —
/// по тем же соображениям, что и [`is_pq_bundle_payload`].
pub fn is_pq_bundle_part_a_payload(raw: &[u8]) -> bool {
    raw.len() == PQ_BUNDLE_PART_A_WIRE_LEN && raw.first() == Some(&PQ_BUNDLE_PART_A_PREFIX)
}

/// Это payload собранного Resource'а с частью Б?
pub fn is_pq_bundle_part_b_payload(raw: &[u8]) -> bool {
    raw.len() == PQ_BUNDLE_PART_B_WIRE_LEN && raw.first() == Some(&PQ_BUNDLE_PART_B_PREFIX)
}

/// Запечатать запрос части бандла. Отличается от [`seal_request`] тем, что
/// называет, КАКУЮ часть просим.
pub fn seal_split_request(
    wanted: &[u8; ADDRESS_LEN],
    want: PqBundleWant,
    link_id: &[u8; 16],
    role: LinkRole,
    link_key: &[u8; 64],
) -> Vec<u8> {
    min_crypto::seal_link(
        link_key,
        link_id,
        role.tx_dir(),
        0,
        &encode_split_bundle_request(wanted, want),
    )
}

/// Собрать часть А О СЕБЕ. Подписей у неё нет — ни RNG, ни часов не нужно.
pub fn build_own_part_a(me: &PrivateIdentity, my_dest: &Destination) -> Vec<u8> {
    PqBundlePartA::build(me, my_dest).to_bytes()
}

/// Собрать часть Б О СЕБЕ. `freshness` даёт вызывающий — как и у монолита.
pub fn build_own_part_b(
    me: &PrivateIdentity,
    my_dest: &Destination,
    mlkem_prekey: &[u8; MLKEM1024_EK_LEN],
    freshness: [u8; FRESHNESS_LEN],
) -> Vec<u8> {
    PqBundlePartB::build(me, my_dest, mlkem_prekey, freshness).to_bytes()
}

/// Проверить часть А и привязать ML-DSA-ключ к записи о пире.
///
/// **Пре-ключ существующей строки сохраняется.** Это не осторожность, а урок
/// `ANNOUNCE-A2`: upsert перезаписывает строку целиком, и «привязали личность»
/// не имеет права стереть уже полученный офлайновый пре-ключ — иначе часть Б,
/// пришедшая раньше повторной части А, молча пропадала бы.
pub fn bind_verified_part_a(
    raw: &[u8],
    peer: [u8; ADDRESS_LEN],
    path_table: &mut PathTable,
    store: &min_store::Store,
    now_ms: i64,
) -> Result<(), BundleBindError> {
    let part_a = PqBundlePartA::from_bytes(raw).map_err(BundleBindError::Parse)?;

    let row = store
        .known_dest_get(peer)
        .map_err(|e| BundleBindError::Store(e.to_string()))?;
    let path_entry = path_table.get(&peer).cloned();
    let core = path_entry
        .as_ref()
        .map(|e| e.public_identity.clone())
        .or_else(|| {
            row.as_ref()
                .and_then(|r| PublicIdentity::from_stored_bytes(&r.identity_pub).ok())
        })
        .ok_or_else(|| BundleBindError::UnknownPeer {
            peer: hex::encode(peer),
        })?;

    let bound = part_a
        .verify(&peer, &core)
        .map_err(BundleBindError::Verify)?;

    let (next_hop, hops) = match (&row, &path_entry) {
        (Some(r), _) => (r.next_hop, r.hops),
        (None, Some(e)) => (e.transport_id, e.hops),
        (None, None) => (None, 0),
    };
    store
        .known_dest_upsert(&min_store::known_dest::KnownDest {
            dest_hash: peer,
            identity_pub: bound.stored_bytes(),
            next_hop,
            hops,
            last_seen_ms: now_ms,
            // Часть А про пре-ключ ничего не знает — переносим, а не обнуляем.
            mlkem_prekey: row.as_ref().and_then(|r| r.mlkem_prekey.clone()),
        })
        .map_err(|e| BundleBindError::Store(e.to_string()))?;

    if let Some(entry) = path_entry {
        path_table.seed(
            peer,
            PathEntry {
                public_identity: bound,
                ..entry
            },
        );
    }
    Ok(())
}

/// Проверить часть Б и положить офлайновый пре-ключ.
///
/// Требует уже привязанной личности (часть А): подпись коммитит к ML-DSA-ключу,
/// и брать его неоткуда, кроме как из `known_destinations`. Если пир ещё
/// core-only — это [`PqBundleError::PeerNotBound`], отдельный отказ, а не
/// «плохая подпись».
pub fn bind_verified_part_b(
    raw: &[u8],
    peer: [u8; ADDRESS_LEN],
    path_table: &PathTable,
    store: &min_store::Store,
    now_ms: i64,
) -> Result<(), BundleBindError> {
    let part_b = PqBundlePartB::from_bytes(raw).map_err(BundleBindError::Parse)?;

    let row = store
        .known_dest_get(peer)
        .map_err(|e| BundleBindError::Store(e.to_string()))?;
    let bound = bound_identity(&peer, path_table, Some(store))
        .ok_or(BundleBindError::Verify(PqBundleError::PeerNotBound))?;

    let prekey = part_b
        .verify(&peer, &bound)
        .map_err(BundleBindError::Verify)?;

    let (next_hop, hops) = match &row {
        Some(r) => (r.next_hop, r.hops),
        None => (None, 0),
    };
    store
        .known_dest_upsert(&min_store::known_dest::KnownDest {
            dest_hash: peer,
            identity_pub: bound.stored_bytes(),
            next_hop,
            hops,
            last_seen_ms: now_ms,
            mlkem_prekey: Some(prekey.to_vec()),
        })
        .map_err(|e| BundleBindError::Store(e.to_string()))?;
    Ok(())
}

#[derive(Debug, Error)]
pub enum BundleBindError {
    #[error("бандл не разобран: {0}")]
    Parse(PqBundleError),
    /// Core-ключи пира неизвестны — проверять бандл не против чего. Так быть
    /// не должно: запрос отправляется по адресу, о котором мы уже что-то знаем.
    #[error("core-ключи пира {peer} неизвестны — проверить бандл не против чего")]
    UnknownPeer { peer: String },
    #[error("бандл отвергнут: {0}")]
    Verify(PqBundleError),
    #[error("persist не удался: {0}")]
    Store(String),
}

/// Проверить пришедший бандл против адреса, ради которого он запрашивался, и —
/// только при успехе — привязать PQ-ключи к записи о пире.
///
/// Порядок «сначала verify, потом запись» тут не стилистический: непроверенный
/// бандл нельзя пускать в `known_destinations` даже временно, иначе
/// `is_pq_bound` начнёт врать, а hybrid-upsert (A2) как раз имеет право
/// перезаписать строку целиком.
///
/// Пишем в оба места, где живёт identity пира: строку на диске (переживает
/// рестарт, warm-up поднимет её уже bound) и in-RAM `PathTable` (иначе текущий
/// процесс до перезапуска считал бы пира core-only и дёргал подтяжку снова).
/// Путевые поля (`next_hop`/`hops`) берём из существующей записи — бандл про
/// маршрут ничего не знает и не должен его затирать.
pub fn bind_verified_bundle(
    raw: &[u8],
    peer: [u8; ADDRESS_LEN],
    path_table: &mut PathTable,
    store: &min_store::Store,
    now_ms: i64,
) -> Result<(), BundleBindError> {
    let bundle = PqBundle::from_bytes(raw).map_err(BundleBindError::Parse)?;

    let row = store
        .known_dest_get(peer)
        .map_err(|e| BundleBindError::Store(e.to_string()))?;
    let path_entry = path_table.get(&peer).cloned();
    let core = path_entry
        .as_ref()
        .map(|e| e.public_identity.clone())
        .or_else(|| {
            row.as_ref()
                .and_then(|r| PublicIdentity::from_stored_bytes(&r.identity_pub).ok())
        })
        .ok_or_else(|| BundleBindError::UnknownPeer {
            peer: hex::encode(peer),
        })?;

    let bound = bundle
        .verify(&peer, &core)
        .map_err(BundleBindError::Verify)?;

    let (next_hop, hops) = match (&row, &path_entry) {
        (Some(r), _) => (r.next_hop, r.hops),
        (None, Some(e)) => (e.transport_id, e.hops),
        (None, None) => (None, 0),
    };
    store
        .known_dest_upsert(&min_store::known_dest::KnownDest {
            dest_hash: peer,
            identity_pub: bound.stored_bytes(),
            next_hop,
            hops,
            // Бандл приехал по живому Link'у — пир только что был на связи.
            last_seen_ms: now_ms,
            mlkem_prekey: Some(bundle.mlkem_prekey.to_vec()),
        })
        .map_err(|e| BundleBindError::Store(e.to_string()))?;

    if let Some(entry) = path_entry {
        path_table.seed(
            peer,
            PathEntry {
                public_identity: bound,
                ..entry
            },
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_ratchet::pqxdh::derive_static_mlkem_from_seed;
    use min_store::known_dest::KnownDest;

    /// `SIM-FIND-13-S3`: попытка умирает от ТИШИНЫ, а не от возраста.
    ///
    /// Прежняя стена по `created_at` рубила передачу, которая исправно шла:
    /// замер `ble_sparse` r=30 дал 60 таких смертей на прогон при средней
    /// собранности 34%, и следующая попытка начинала те же 17 part'ов с нуля.
    /// Обратная сторона тут же: «идёт, но не сходится» обязано кончиться —
    /// иначе слот подтяжки к пиру занят навсегда.
    #[test]
    fn pull_expires_on_silence_but_hard_ceiling_still_ends_it() {
        let t0 = tokio::time::Instant::now();
        let mut pull = BundlePull {
            peer: [0x11; ADDRESS_LEN],
            created_at: t0,
            phase: BundlePullPhase::AwaitingBundle {
                req_wire: vec![0xC2],
                last_req_sent: t0,
                attempts: 0,
            },
            lr_wire: Vec::new(),
            last_lr_sent: t0,
            last_progress: t0,
        };

        assert!(
            !pull.expired(t0 + PQ_BUNDLE_PULL_TTL - Duration::from_secs(1)),
            "до конца окна тишины попытка жива"
        );
        assert!(
            pull.expired(t0 + PQ_BUNDLE_PULL_TTL),
            "полное окно тишины — мертва"
        );

        // Байты шли на 25-й секунде ⇒ на 50-й попытка жива, хотя по прежнему
        // правилу (стена от created_at) она была бы уже мертва.
        pull.note_progress(t0 + Duration::from_secs(25));
        assert!(
            !pull.expired(t0 + Duration::from_secs(50)),
            "передача с прогрессом переживает прежнюю стену TTL"
        );

        // …но не вечно: прогресс за 5 с до потолка его не отменяет.
        pull.note_progress(t0 + PQ_BUNDLE_PULL_HARD_TTL - Duration::from_secs(5));
        assert!(
            pull.expired(t0 + PQ_BUNDLE_PULL_HARD_TTL),
            "жёсткий потолок кончает попытку даже при свежем прогрессе"
        );
    }

    struct Peer {
        priv_id: PrivateIdentity,
        dest: Destination,
        prekey: [u8; MLKEM1024_EK_LEN],
    }

    fn peer() -> Peer {
        let priv_id = PrivateIdentity::generate();
        let dest = Destination::single_input(&priv_id.public(), "lxmf", &["delivery"]).unwrap();
        let (_dk, prekey) = derive_static_mlkem_from_seed(&priv_id.mlkem_derivation_seed());
        Peer {
            priv_id,
            dest,
            prekey,
        }
    }

    impl Peer {
        fn bundle_wire(&self) -> Vec<u8> {
            build_own_bundle(
                &self.priv_id,
                &self.dest,
                &self.prekey,
                [0x5A; FRESHNESS_LEN],
            )
        }
        fn core(&self) -> PublicIdentity {
            PublicIdentity::from_bytes(&self.priv_id.public().to_bytes()).unwrap()
        }
    }

    /// Записать пира так, как его знает получатель слим-announce: адрес, путь,
    /// core-ключи — и никакого PQ-материала.
    fn seed_core_only(store: &min_store::Store, table: &mut PathTable, p: &Peer, hops: u8) {
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: p.dest.hash,
                identity_pub: p.core().stored_bytes(),
                next_hop: Some([0x42; ADDRESS_LEN]),
                hops,
                last_seen_ms: 1_000,
                mlkem_prekey: None,
            })
            .unwrap();
        table.seed(
            p.dest.hash,
            PathEntry {
                public_identity: p.core(),
                hops,
                transport_id: Some([0x42; ADDRESS_LEN]),
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
    }

    #[test]
    fn bound_bundle_lands_in_store_and_path_table() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = peer();
        seed_core_only(&store, &mut table, &p, 3);
        assert!(!table.get(&p.dest.hash).unwrap().is_pq_bound());

        bind_verified_bundle(&p.bundle_wire(), p.dest.hash, &mut table, &store, 9_000).unwrap();

        // Диск: строка стала bound, пре-ключ появился, путь НЕ затёрт.
        let row = store.known_dest_get(p.dest.hash).unwrap().unwrap();
        assert!(row.is_pq_bound());
        assert_eq!(row.mlkem_prekey.as_deref(), Some(&p.prekey[..]));
        assert_eq!(row.next_hop, Some([0x42; ADDRESS_LEN]));
        assert_eq!(row.hops, 3);
        assert_eq!(row.last_seen_ms, 9_000);

        // RAM: тот же процесс больше не считает пира core-only (иначе A4
        // дёргал бы подтяжку по кругу до рестарта).
        let entry = table.get(&p.dest.hash).unwrap();
        assert!(entry.is_pq_bound());
        assert_eq!(entry.identity_hash(), Some(p.dest.identity_hash));
        assert_eq!(entry.hops, 3);
    }

    /// Несущая гарантия A3b на уровне узла: бандл, снятый с чужого обмена,
    /// не привязывается к нашему пиру — и ничего не записывает.
    #[test]
    fn bundle_of_another_peer_is_rejected_and_writes_nothing() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let victim = peer();
        let attacker = peer();
        seed_core_only(&store, &mut table, &victim, 1);

        let err = bind_verified_bundle(
            &attacker.bundle_wire(),
            victim.dest.hash,
            &mut table,
            &store,
            9_000,
        )
        .expect_err("бандл атакующего не должен привязаться к адресу жертвы");
        assert!(
            matches!(err, BundleBindError::Verify(PqBundleError::AddressMismatch)),
            "ожидался отказ по адресной привязке, получено: {err}"
        );

        let row = store.known_dest_get(victim.dest.hash).unwrap().unwrap();
        assert!(
            !row.is_pq_bound(),
            "отвергнутый бандл не должен попасть в store"
        );
        assert!(row.mlkem_prekey.is_none());
        assert!(!table.get(&victim.dest.hash).unwrap().is_pq_bound());
    }

    /// Про пира, о котором не известно ничего, проверять бандл не против чего —
    /// это честный отказ, а не молчаливая запись «на веру».
    #[test]
    fn unknown_peer_is_an_honest_failure() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = peer();
        let err = bind_verified_bundle(&p.bundle_wire(), p.dest.hash, &mut table, &store, 9_000)
            .expect_err("без core-ключей проверка невозможна");
        assert!(matches!(err, BundleBindError::UnknownPeer { .. }));
        assert!(store.known_dest_get(p.dest.hash).unwrap().is_none());
    }

    /// A4: пир, о котором известны только core-ключи, требует бандла — это и
    /// есть триггер ленивой подтяжки.
    #[test]
    fn core_only_peer_needs_bundle() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = peer();
        seed_core_only(&store, &mut table, &p, 2);

        match pq_readiness(&p.dest.hash, &table, &store) {
            PqReadiness::NeedsBundle(core) => {
                assert_eq!(core.to_bytes(), p.core().to_bytes());
            }
            _ => panic!("core-only запись обязана требовать бандл"),
        }
    }

    /// …и перестаёт требовать сразу после привязки: подтяжка одноразова за
    /// жизнь контакта, иначе каждая отправка стоила бы вторых 6.9 КБ.
    #[test]
    fn bound_peer_is_ready_and_pull_is_not_repeated() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = peer();
        seed_core_only(&store, &mut table, &p, 2);
        bind_verified_bundle(&p.bundle_wire(), p.dest.hash, &mut table, &store, 9_000).unwrap();

        match pq_readiness(&p.dest.hash, &table, &store) {
            PqReadiness::Bound(id) => assert_eq!(id.hash(), p.dest.identity_hash),
            _ => panic!("после привязки бандл больше не нужен"),
        }
    }

    /// Проверенная строка на диске решает даже при пустой RAM-таблице:
    /// после рестарта пир не должен превращаться обратно в непроверенного.
    #[test]
    fn bound_row_on_disk_survives_empty_path_table() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = peer();
        seed_core_only(&store, &mut table, &p, 2);
        bind_verified_bundle(&p.bundle_wire(), p.dest.hash, &mut table, &store, 9_000).unwrap();

        let empty = PathTable::new();
        assert!(matches!(
            pq_readiness(&p.dest.hash, &empty, &store),
            PqReadiness::Bound(_)
        ));
    }

    #[test]
    fn unknown_peer_is_unknown() {
        let store = min_store::Store::open_in_memory().unwrap();
        let table = PathTable::new();
        assert!(matches!(
            pq_readiness(&[0x77; ADDRESS_LEN], &table, &store),
            PqReadiness::Unknown
        ));
    }

    /// Демукс payload'а Resource'а: тег формата И точная длина.
    ///
    /// Вторая половина — не педантизм. По тому же Link'у едет подписанный
    /// LXMF-wire, начинающийся со случайного байта `destination_hash`: на одном
    /// теге каждое 256-е сообщение уезжало бы в разбор бандла и терялось.
    #[test]
    fn payload_demux_needs_tag_and_exact_length() {
        let p = peer();
        let wire = p.bundle_wire();
        assert!(is_pq_bundle_payload(&wire));

        // Чужой payload, случайно начавшийся с 0xC1, бандлом не считается.
        let mut lxmf_like = vec![0u8; 512];
        lxmf_like[0] = PQ_BUNDLE_PREFIX;
        assert!(!is_pq_bundle_payload(&lxmf_like));
        // …и наоборот: правильная длина с чужим тегом — тоже не бандл.
        let mut wrong_tag = wire.clone();
        wrong_tag[0] = min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX;
        assert!(!is_pq_bundle_payload(&wrong_tag));

        assert!(!is_pq_bundle_payload(&[]));
    }
}
