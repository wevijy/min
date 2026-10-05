// SPDX-License-Identifier: Apache-2.0
//! ANNOUNCE-A3b: подтяжка PQ-бандла пира по установленному Link'у.
//!
//! A3a дал кодек и самопроверку бандла (`min_ratchet::pq_bundle`), но ни одного
//! байта на провод. Здесь — проводка: **запрос → ответ Resource'ом → привязка
//! проверенного ключа к записи о пире**.
//!
//! ## Форма обмена
//!
//! ```text
//! Alice                                            Bob
//!   │  LinkRequest ──────────────────────────────────▶   классический Link
//!   │  ◀──────────────────────────────────── LinkProof   (X25519+Ed25519)
//!   │  запрос 27 Б, ctx = CONTEXT_PQ_BUNDLE_REQ ────▶   «дай часть А адреса X»
//!   │  ◀──────────────── часть А 1964 Б Resource'ом     (чанки + ARQ)
//!   │  verify против адреса X (S8c) → persist
//!   │  запрос 27 Б «дай часть Б» ──────────────────▶   S4: сразу, пока Link жив
//!   │  ◀──────────────── часть Б 5003 Б Resource'ом     офлайновый пре-ключ
//! ```
//!
//! Запрос и ответ едут РАЗНЫМИ путями намеренно: 27 Б влезают в один
//! Link-пакет, тысячи байт ключевого материала — нет (на BLE это 39 фрагментов, и потеря любого убила бы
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
use min_path::{PathEntry, PathTable};
use min_ratchet::pair_secret::PAIR_CLOCK_SKEW_SECS;
use min_ratchet::pq_bundle::{
    encode_split_bundle_request, PqBundleCached, PqBundleError, PqBundlePartA, PqBundlePartB,
    PqBundleWant, SignedPrekey, FRESHNESS_LEN, PQ_BUNDLE_PART_A_PREFIX, PQ_BUNDLE_PART_A_WIRE_LEN,
    PQ_BUNDLE_PART_B_PREFIX, PQ_BUNDLE_PART_B_WIRE_LEN,
};
use min_ratchet::prekey_rotation::{
    OfflinePrekeyStore, PrekeyPublic, PrekeyStoreError, RotationOutcome, PREKEY_GRACE_SECS,
    PREKEY_ROTATION_PERIOD_SECS,
};
use min_store::known_dest::PeerPrekey;
use thiserror::Error;
use tracing::{info, warn};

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

/// `BUNDLE-B-LAZY-PULL`: **зачем** мы тянем бандл — и, следовательно, нужна ли
/// нам часть Б.
///
/// Различитель не косметический: офлайн-конверт запечатывает ОТПРАВИТЕЛЬ, и
/// единственный потребитель хранимого пре-ключа — `offline_target`
/// (`known_dest_prekey`). Сторона, которой бандл нужен лишь чтобы проверить
/// подпись входящего (`lxmf_source_hash` выводится из полной identity), не
/// использует пре-ключ ни одним байтом — и до этой правки платила за него
/// [`min_ratchet::pq_bundle::PQ_BUNDLE_PART_B_WIRE_LEN`] = 5003 Б на каждое
/// знакомство.
///
/// Аргумент обязателен у [`crate::node`]-вызовов намеренно: пусть новый сайт
/// подтяжки перечисляет компилятор, а не ревьюер.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PullIntent {
    /// Мы собираемся ЭТОМУ пиру писать: отправка, приглашение в группу,
    /// придержанная очередь, явное добавление в контакты. Пре-ключ понадобится,
    /// когда он уйдёт в офлайн, — а тянуть его можно только пока он здесь.
    ToSend,
    /// Нам нужна только его личность — проверить подпись уже пришедшего от него
    /// пакета. Часть Б в этой роли не участвует.
    ToVerify,
}

/// Одна идущая подтяжка бандла, keyed по `link_id` в `node_loop`.
pub struct BundlePull {
    /// Чей бандл ждём. Этот адрес и будет назван в `PqBundle::verify` —
    /// принять «бандл вообще» API не даёт.
    pub peer: [u8; ADDRESS_LEN],
    /// Какую часть просит ПЕРВЫЙ запрос этой подтяжки. `Verify` — обычный путь
    /// первого контакта (часть А, за ней по гейту часть Б); `Prekey` — догон
    /// пре-ключа у пира, чья личность уже проверена (`BUNDLE-B-LAZY-PULL`:
    /// отвечавший выучил личность без части Б, а потом сам решил написать).
    pub want: PqBundleWant,
    pub created_at: tokio::time::Instant,
    pub phase: BundlePullPhase,
    /// ANNOUNCE-A5: сохранённый `LinkRequest` подтяжки — чтобы ре-слать его на
    /// announce вернувшегося пира (SIM-FIND-9 для ratchet-LR, здесь то же
    /// самое для LR подтяжки). До A5 путь был редким и жил без ре-send'а;
    /// после слима им начинается КАЖДЫЙ первый контакт, и потерянный LR стоит
    /// целого окна [`PQ_BUNDLE_PULL_TTL`] молчания.
    pub lr_wire: Vec<u8>,
    /// TASK-170 §3.0: the challenge every request of this pull carries. Fixed
    /// for the whole pull (it lives inside `req_wire` and repeats with it);
    /// the owner answering about itself puts it into part B's `freshness`.
    pub challenge: [u8; FRESHNESS_LEN],
    /// Когда `lr_wire` уходил в эфир последний раз.
    pub last_lr_sent: tokio::time::Instant,
    /// `SIM-FIND-13-S3`: когда по этой подтяжке последний раз пришёл хоть один
    /// байт ответа (ADV либо part). От него, а не от `created_at`, считается
    /// [`PQ_BUNDLE_PULL_TTL`].
    pub last_progress: tokio::time::Instant,
    /// TASK-170 §3.0 "what is kept": part A as this pull bound it, so part B
    /// completes a bundle for the cache. `None` on a pull that asked part B
    /// alone: part A came earlier and its bytes were not kept.
    pub part_a: Option<Vec<u8>>,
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

/// Rule E of `LINK-PQ-UPGRADE` (§5.4): the cores this node holds for `dest`.
/// The proved identity's core when there is one; otherwise every core-only
/// core, RAM and disk. An extra core only withholds a stamp exception, so an
/// error here goes to the safe side.
pub fn peer_cores(
    dest: &[u8; ADDRESS_LEN],
    path_table: &PathTable,
    store: Option<&min_store::Store>,
) -> Vec<[u8; 64]> {
    let (from_ram, from_disk) = lookup_identity(dest, path_table, store);
    if let Some(id) = bound_of(&from_ram, &from_disk) {
        return vec![id.to_bytes()];
    }
    [from_ram, from_disk]
        .into_iter()
        .flatten()
        .map(|id| id.to_bytes())
        .collect()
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
    (from_ram, identity_on_disk(dest, store))
}

/// Дисковая половина [`lookup_identity`] — отдельной функцией, чтобы
/// disk-only вызывающий не переписывал разбор строки третьей копией.
fn identity_on_disk(
    dest: &[u8; ADDRESS_LEN],
    store: Option<&min_store::Store>,
) -> Option<PublicIdentity> {
    store
        .and_then(|s| s.known_dest_get(*dest).ok().flatten())
        .and_then(|kd| PublicIdentity::from_stored_bytes(&kd.identity_pub).ok())
}

/// То же правило, что [`bound_identity`], но по ОДНОМУ диску — для
/// вызывающих вне `node_loop`'а (FFI), которым in-RAM `PathTable` недоступна.
///
/// **Ослабления нет, и это проверено по коду, а не предположено:** bound-identity
/// попадает на диск в `bind_bundle_part_a` РАНЬШЕ, чем в таблицу
/// (`known_dest_upsert` стоит перед `path_table.seed`), а тёплый старт наоборот
/// засевает таблицу из диска (`handlers::warm_path_table`). Диск — тот же
/// авторитет, а не его подмножество «на всякий случай».
///
/// Промах здесь означает «пир незнаком» и обязан вести к ОТКАЗУ в доверии, а
/// не к его выдаче: вызывающий не имеет права схлопнуть `None` в «ок».
pub fn bound_identity_on_disk(
    dest: &[u8; ADDRESS_LEN],
    store: &min_store::Store,
) -> Option<PublicIdentity> {
    bound_of(&None, &identity_on_disk(dest, Some(store)))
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
/// по тем же соображениям, что и [`is_pq_bundle_part_a_payload`].
pub fn is_pq_bundle_part_a_payload(raw: &[u8]) -> bool {
    raw.len() == PQ_BUNDLE_PART_A_WIRE_LEN && raw.first() == Some(&PQ_BUNDLE_PART_A_PREFIX)
}

/// Это payload собранного Resource'а с частью Б?
pub fn is_pq_bundle_part_b_payload(raw: &[u8]) -> bool {
    raw.len() == PQ_BUNDLE_PART_B_WIRE_LEN && raw.first() == Some(&PQ_BUNDLE_PART_B_PREFIX)
}

/// Запечатать запрос части бандла: it names which part is asked for and
/// carries the pull challenge (TASK-170 §3.0).
pub fn seal_split_request(
    wanted: &[u8; ADDRESS_LEN],
    want: PqBundleWant,
    challenge: &[u8; FRESHNESS_LEN],
    link_id: &[u8; 16],
    role: LinkRole,
    link_key: &[u8; 64],
) -> Vec<u8> {
    min_crypto::seal_link(
        link_key,
        link_id,
        role.tx_dir(),
        0,
        &encode_split_bundle_request(wanted, want, challenge),
    )
}

/// A fresh challenge for one bundle pull: random bytes only, so the owner's
/// answer carrying it cannot have been issued before the request.
pub fn new_pull_challenge() -> [u8; FRESHNESS_LEN] {
    let mut challenge = [0u8; FRESHNESS_LEN];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut challenge);
    challenge
}

/// Собрать часть А О СЕБЕ. Подписей у неё нет — ни RNG, ни часов не нужно.
pub fn build_own_part_a(me: &PrivateIdentity, my_dest: &Destination) -> Vec<u8> {
    PqBundlePartA::build(me, my_dest).to_bytes()
}

/// `PROP-PEER-KEY-FROM-BUNDLE`: which of this node's own destinations a bundle
/// request names, if that destination answers the part asked for.
///
/// The delivery address answers both parts. The propagation address answers
/// part A only (decision 2026-09-19, F7): part A is how a peer node or a
/// client proves this node's key before talking to its store, and the part is
/// built with the propagation destination's `name_hash`, so it verifies against
/// that address and no other. Part B is not served there: offline envelopes are
/// sealed to delivery addresses, so a prekey signed for the propagation address
/// would have no consumer.
///
/// `None`: not our address, or part B asked of the propagation address — the
/// request is ignored, as a request for a foreign address always was.
pub fn own_bundle_dest<'a>(
    wanted: &[u8; ADDRESS_LEN],
    want: PqBundleWant,
    delivery: &'a Destination,
    propagation: Option<&'a Destination>,
) -> Option<&'a Destination> {
    if wanted == &delivery.hash {
        return Some(delivery);
    }
    propagation.filter(|p| &p.hash == wanted && want == PqBundleWant::Verify)
}

/// `PROP-PEER-KEY-FROM-BUNDLE`, requesting side: does `peer` answer part B at
/// all? Not when it is the propagation address of the identity it has just
/// proved — [`own_bundle_dest`] answers part A only there. A part B request to
/// it would go unanswered: the pull would repeat it, wait out
/// [`PQ_BUNDLE_PULL_TTL`] and report `PqBundleFailed` after a bind that
/// succeeded.
pub fn serves_prekey(peer: &[u8; ADDRESS_LEN], proved: &PublicIdentity) -> bool {
    crate::prop_peer::propagation_dest_of(proved).as_ref() != Some(peer)
}

/// Собрать часть Б О СЕБЕ. `freshness` даёт вызывающий — как и у монолита.
///
/// `PREKEY-ROTATION` S2: part B carries the signed prekey `spk` (normally
/// [`OfflinePrekeyStore::current`]), not a key derived from the identity seed.
pub fn build_own_part_b(
    me: &PrivateIdentity,
    my_dest: &Destination,
    spk: &PrekeyPublic,
    freshness: [u8; FRESHNESS_LEN],
) -> Vec<u8> {
    PqBundlePartB::build(me, my_dest, spk, freshness).to_bytes()
}

// ─────────── PREKEY-ROTATION S2: own slots on the node ───────────

/// Why this node's own offline prekey slots could not be loaded.
#[derive(Debug, Error)]
pub enum OwnPrekeysError {
    #[error("own prekey slots: store: {0}")]
    Store(#[from] min_store::StoreError),
    #[error("own prekey slots: {0}")]
    Format(#[from] PrekeyStoreError),
}

/// Load this node's own offline prekey slots from the store's sidecar. When
/// none were saved yet, issue the first epoch at `now_secs` and persist it
/// before returning, so that a key handed out is a key that survives restart.
/// Never rotates: the caller decides whether it owns rotation
/// ([`boot_own_prekeys`] does; a reader beside a running node must not).
///
/// `PREKEY-ROTATION` S3: the first-epoch creation is race-safe against a
/// concurrent caller doing the same thing for the same store path (FFI's
/// `intro_card_export` vs. the node loop's own boot both call this before
/// either has claimed the sidecar). [`min_store::Store::own_prekeys_save_new`]
/// only writes if the file is still absent; the loser re-reads and adopts the
/// winner's epoch instead of handing out a key that was never the one
/// persisted.
pub fn load_own_prekeys(
    store: &min_store::Store,
    now_secs: u64,
) -> Result<OfflinePrekeyStore, OwnPrekeysError> {
    if let Some(bytes) = store.own_prekeys_load()? {
        return Ok(OfflinePrekeyStore::from_bytes(&bytes)?);
    }
    let fresh = OfflinePrekeyStore::new(now_secs);
    if store.own_prekeys_save_new(&fresh.to_bytes())? {
        return Ok(fresh);
    }
    // Lost the race: someone else created the sidecar between our `load` and
    // our `save_new`. Their epoch is the durable one — use it.
    match store.own_prekeys_load()? {
        Some(bytes) => Ok(OfflinePrekeyStore::from_bytes(&bytes)?),
        None => Ok(fresh), // the winner's file vanished again — fall back to ours
    }
}

/// Node boot: load the slots, rotate if the current epoch is due, persist.
/// The flag is `true` when the slots returned live in memory only — the
/// store was locked or the save failed — and [`settle_own_prekeys`] owes
/// them to the sidecar.
///
/// A sidecar that does not load (sealed under another DEK, corrupt) cannot
/// open anything under this store, so it is replaced by a fresh first epoch;
/// envelopes sealed to the seed-derived epoch 0 still open (decrypt-only).
/// A locked store hides the sidecar the same way, but there the fresh epoch
/// is laid over it on unlock instead of replacing it.
pub fn boot_own_prekeys(store: &min_store::Store, now_secs: u64) -> (OfflinePrekeyStore, bool) {
    let mut unsaved = false;
    let mut own = match load_own_prekeys(store, now_secs) {
        Ok(own) => own,
        Err(e) => {
            warn!(error = %e, "PREKEY-ROTATION: own prekey slots unreadable — issuing a fresh epoch");
            let fresh = OfflinePrekeyStore::new(now_secs);
            if let Err(e) = store.own_prekeys_save(&fresh.to_bytes()) {
                warn!(error = %e, "PREKEY-ROTATION: fresh prekey slots not persisted");
                unsaved = true;
            }
            fresh
        }
    };
    rotate_own_prekeys(&mut own, store, now_secs);
    (own, unsaved)
}

/// TASK-170 step 4г (§7.3 "dead SPK"): slots that live in memory only — a
/// fresh epoch issued while the store was locked — go to the sidecar once it
/// is writable, laid over whatever the sidecar holds
/// ([`OfflinePrekeyStore::laid_over`]) rather than replacing it, since
/// envelopes in flight were sealed to those slots. A sidecar that does not
/// load is replaced, as at boot. `true` when the slots are on disk now; on
/// `false` the store is still locked or the save failed, and `own` is as it
/// was.
pub fn settle_own_prekeys(
    own: &mut OfflinePrekeyStore,
    store: &min_store::Store,
    now_secs: u64,
) -> bool {
    if store.is_locked() {
        return false;
    }
    let memory = match OfflinePrekeyStore::from_bytes(&own.to_bytes()) {
        Ok(memory) => memory,
        Err(e) => {
            warn!(error = %e, "PREKEY-ROTATION: own prekey slots do not round-trip");
            return false;
        }
    };
    let merged = match load_own_prekeys(store, now_secs) {
        Ok(disk) => memory.laid_over(disk),
        Err(e) => {
            warn!(error = %e, "PREKEY-ROTATION: sidecar unreadable on settling — replaced");
            memory
        }
    };
    if let Err(e) = store.own_prekeys_save(&merged.to_bytes()) {
        warn!(error = %e, "PREKEY-ROTATION: in-memory prekey slots still not persisted");
        return false;
    }
    info!(
        epochs = merged.live_epoch_count(),
        "PREKEY-ROTATION: epoch issued while locked persisted over the sidecar"
    );
    *own = merged;
    true
}

/// Rotate (and prune) the node's own slots if due, committing the change only
/// once it is persisted. A rotation kept in RAM alone would hand out a key that
/// the next restart forgets, so while the store is locked, or when the save
/// fails, the slots stay as they were and the returned outcome is empty.
///
/// `PREKEY-ROTATION` S3: this is also the whole policy for "a slot past its
/// window while the DEK is locked" — for this function; the node's tick
/// rotates in memory instead (TASK-221, [`rotate_own_prekeys_on_tick`]),
/// since the sender's rule now refuses an SPK past its life. A locked store neither rotates NOR
/// prunes (both happen together, gated by the same check above), so the
/// overdue epoch simply stays exactly as it was: still served in part B
/// ([`serve_own_part_b`] calls this first, then signs `own.current()`
/// regardless of whether it just rotated), and still live for trial-open
/// ([`OfflinePrekeyStore::open_offline_envelope`] does not consult
/// `valid_until` either — presence in `slots` is the only gate). Nothing
/// anywhere compares a `valid_until` against wall-clock `now` before sealing
/// or opening (`grep valid_until` turns up only the signed wire field and its
/// round-trip, never a staleness check), so a sender who seals against an
/// epoch that is overdue-but-not-yet-pruned always succeeds, and the locked
/// node can still open it — the private half is in RAM, independent of the
/// DEK. The cost is silent: forward secrecy stops advancing for as long as
/// the device stays locked, resuming on unlock (the node loop runs this on
/// `DekUnlock`, step 4г, as well as on boot and tick). This
/// is the considered choice, not a gap — an enforced expiry would trade a
/// benign FS pause for actual delivery failures, the same regression already
/// rejected once for `ONBOARD-1-NFC` (`PREKEY-ROTATION`: "a cutoff today
/// would reject cards with a live key — a pure regression").
pub fn rotate_own_prekeys(
    own: &mut OfflinePrekeyStore,
    store: &min_store::Store,
    now_secs: u64,
) -> RotationOutcome {
    if store.is_locked() {
        return RotationOutcome::default();
    }
    let mut next = match OfflinePrekeyStore::from_bytes(&own.to_bytes()) {
        Ok(next) => next,
        Err(e) => {
            warn!(error = %e, "PREKEY-ROTATION: own prekey slots do not round-trip");
            return RotationOutcome::default();
        }
    };
    let outcome = next.rotate_if_due(now_secs);
    if !outcome.rotated() && outcome.pruned.is_empty() {
        return outcome;
    }
    if let Err(e) = store.own_prekeys_save(&next.to_bytes()) {
        warn!(error = %e, "PREKEY-ROTATION: rotation not persisted — keeping the current epoch");
        return RotationOutcome::default();
    }
    *own = next;
    outcome
}

/// TASK-221: the rotation tick. On an open store it rotates as
/// [`rotate_own_prekeys`] does. On a locked one it rotates in memory and
/// sets `unsaved`, so [`settle_own_prekeys`] lays the slots over the sidecar
/// on unlock: a node locked past the life of its prekey still hands out one
/// that carries a new pair. Serving part B does not do this — it has no
/// `unsaved` to set — so the tick alone rotates while locked.
pub fn rotate_own_prekeys_on_tick(
    own: &mut OfflinePrekeyStore,
    store: &min_store::Store,
    now_secs: u64,
    unsaved: &mut bool,
) -> RotationOutcome {
    if !store.is_locked() {
        return rotate_own_prekeys(own, store, now_secs);
    }
    let outcome = own.rotate_if_due(now_secs);
    if outcome.rotated() || !outcome.pruned.is_empty() {
        *unsaved = true;
    }
    outcome
}

/// Serve part B about ourselves: rotate first if the current epoch is due, then
/// sign the current epoch's key. Part B is the only way a sender learns the
/// key, so it must never carry an epoch that has already been retired.
pub fn serve_own_part_b(
    me: &PrivateIdentity,
    my_dest: &Destination,
    own: &mut OfflinePrekeyStore,
    store: &min_store::Store,
    now_secs: u64,
    freshness: [u8; FRESHNESS_LEN],
) -> Vec<u8> {
    rotate_own_prekeys(own, store, now_secs);
    build_own_part_b(me, my_dest, &own.current(), freshness)
}

/// TASK-170 §3.0: this node's own bundle as a cache answer (`0xC9`), so an
/// asker receives the owner and a cache through one path. Rotates first, as
/// [`serve_own_part_b`] does.
pub fn serve_own_cached(
    me: &PrivateIdentity,
    my_dest: &Destination,
    own: &mut OfflinePrekeyStore,
    store: &min_store::Store,
    now_secs: u64,
    freshness: [u8; FRESHNESS_LEN],
) -> Vec<u8> {
    rotate_own_prekeys(own, store, now_secs);
    PqBundleCached {
        core_pub: me.public().to_bytes(),
        part_a: PqBundlePartA::build(me, my_dest),
        part_b: PqBundlePartB::build(me, my_dest, &own.current(), freshness),
    }
    .to_bytes()
}

/// A verified signed prekey in its stored form.
fn stored_prekey(spk: &SignedPrekey) -> PeerPrekey {
    PeerPrekey {
        x25519_pub: spk.x25519_pub,
        mlkem_ek: spk.mlkem_ek.to_vec(),
        valid_until: spk.valid_until,
    }
}

/// Проверить часть А и привязать ML-DSA-ключ к записи о пире.
///
/// **Пре-ключ существующей строки сохраняется.** Это не осторожность, а урок
/// `ANNOUNCE-A2`: upsert перезаписывает строку целиком, и «привязали личность»
/// не имеет права стереть уже полученный офлайновый пре-ключ — иначе часть Б,
/// пришедшая раньше повторной части А, молча пропадала бы.
///
/// Returns the identity the part proved, so the caller decides what follows
/// (part B or not, [`serves_prekey`]) by the keys just checked, not by a
/// re-read of the row.
pub fn bind_verified_part_a(
    raw: &[u8],
    peer: [u8; ADDRESS_LEN],
    path_table: &mut PathTable,
    store: &min_store::Store,
    now_ms: i64,
) -> Result<PublicIdentity, BundleBindError> {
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
            prekey: row.as_ref().and_then(|r| r.prekey.clone()),
        })
        .map_err(|e| BundleBindError::Store(e.to_string()))?;

    if let Some(entry) = path_entry {
        path_table.seed(
            peer,
            PathEntry {
                public_identity: bound.clone(),
                ..entry
            },
        );
    }
    Ok(bound)
}

/// `hops` of a `known_destinations` row that carries an identity and no path.
/// Warm start (`handlers::warm_up_path_table`) seeds no route from such a row;
/// a peer's announce rewrites the path fields as it does for any row.
pub const NO_PATH_HOPS: u8 = u8::MAX;

/// `LINK-PQ-UPGRADE` §6.4 item 6: after M3, keep the hybrid identity the
/// upgrade proved for `dest`, the address M3 recomputed and the claim named.
///
/// Modelled on [`bind_verified_part_a`], with two differences the design names:
/// - the identity proves its own address, so there is no check against a
///   stored core — that check would refuse exactly the first contact;
/// - with neither a row nor a RAM entry the row is written with
///   [`NO_PATH_HOPS`], so that no false direct-neighbour path is seeded from
///   it (revision 5).
///
/// `next_hop`, `hops` and the prekey carry over from the row or the RAM entry
/// (`INSERT OR REPLACE` would erase them); `last_seen_ms` is now. A RAM entry
/// gets the same identity, replacing a forged core-only one.
pub fn bind_proved_identity(
    dest: [u8; ADDRESS_LEN],
    identity: &PublicIdentity,
    path_table: &mut PathTable,
    store: &min_store::Store,
    now_ms: i64,
) -> Result<(), BundleBindError> {
    let row = store
        .known_dest_get(dest)
        .map_err(|e| BundleBindError::Store(e.to_string()))?;
    let path_entry = path_table.get(&dest).cloned();
    let (next_hop, hops) = match (&row, &path_entry) {
        (Some(r), _) => (r.next_hop, r.hops),
        (None, Some(e)) => (e.transport_id, e.hops),
        (None, None) => (None, NO_PATH_HOPS),
    };
    store
        .known_dest_upsert(&min_store::known_dest::KnownDest {
            dest_hash: dest,
            identity_pub: identity.stored_bytes(),
            next_hop,
            hops,
            last_seen_ms: now_ms,
            prekey: row.as_ref().and_then(|r| r.prekey.clone()),
        })
        .map_err(|e| BundleBindError::Store(e.to_string()))?;
    if let Some(entry) = path_entry {
        path_table.seed(
            dest,
            PathEntry {
                public_identity: identity.clone(),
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
///
/// TASK-170 §3.0 order: the signature, then the future ceiling (for any
/// source, the owner included), then forward-only against the held prekey.
/// Part B whose `freshness` is this pull's `challenge` was issued by the
/// owner after the request and replaces the held one whatever its
/// `valid_until`; any other part B with an older `valid_until` is refused and
/// with an equal one changes nothing.
pub fn bind_verified_part_b(
    raw: &[u8],
    peer: [u8; ADDRESS_LEN],
    challenge: &[u8; FRESHNESS_LEN],
    path_table: &PathTable,
    store: &min_store::Store,
    now_ms: i64,
) -> Result<PartBBound, BundleBindError> {
    let part_b = PqBundlePartB::from_bytes(raw).map_err(BundleBindError::Parse)?;

    let row = store
        .known_dest_get(peer)
        .map_err(|e| BundleBindError::Store(e.to_string()))?;
    let bound = bound_identity(&peer, path_table, Some(store))
        .ok_or(BundleBindError::Verify(PqBundleError::PeerNotBound))?;

    let prekey = part_b
        .verify(&peer, &bound)
        .map_err(BundleBindError::Verify)?;

    let now_secs = u64::try_from(now_ms / 1000).unwrap_or(0);
    let ceiling = part_b_ceiling(now_secs);
    if prekey.valid_until > ceiling {
        return Err(BundleBindError::Future {
            valid_until: prekey.valid_until,
            ceiling,
        });
    }
    let checked = PartBBound {
        identity: bound.clone(),
        valid_until: prekey.valid_until,
        from_owner: part_b.freshness == *challenge,
    };
    let held = row
        .as_ref()
        .and_then(|r| r.prekey.as_ref())
        .map(|p| p.valid_until);
    if let Some(held) = held.filter(|_| !checked.from_owner) {
        if prekey.valid_until < held {
            return Err(BundleBindError::Rollback {
                held,
                got: prekey.valid_until,
            });
        }
        if prekey.valid_until == held {
            return Ok(checked);
        }
    }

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
            prekey: Some(stored_prekey(&prekey)),
        })
        .map_err(|e| BundleBindError::Store(e.to_string()))?;
    Ok(checked)
}

/// What [`bind_verified_part_b`] checked: enough for the caller to keep the
/// bundle in the cache (§3.0 "what is kept").
#[derive(Debug, Clone)]
pub struct PartBBound {
    /// The identity part B verified against.
    pub identity: PublicIdentity,
    pub valid_until: u64,
    /// Part B carries this pull's challenge: the owner issued it after the
    /// request.
    pub from_owner: bool,
}

/// What [`bind_verified_cached`] bound, as the cache keeps it.
#[derive(Debug, Clone)]
pub struct CachedBound {
    pub from_owner: bool,
    pub row: min_store::bundle_cache::CachedBundle,
}

/// TASK-170 §3.0: bind a cache answer `raw` about `peer`, asked with
/// `challenge`. The answer proves its identity by the address equation, so
/// a peer known by nothing but its address is bound as well; its part B then
/// takes the checks of [`bind_verified_part_b`]. `from_owner` when part B
/// carries the challenge: the owner answered about itself.
pub fn bind_verified_cached(
    raw: &[u8],
    peer: [u8; ADDRESS_LEN],
    challenge: &[u8; FRESHNESS_LEN],
    path_table: &mut PathTable,
    store: &min_store::Store,
    now_ms: i64,
) -> Result<CachedBound, BundleBindError> {
    let cached = PqBundleCached::from_bytes(raw).map_err(BundleBindError::Parse)?;
    let (bound, _) = cached.verify(&peer).map_err(BundleBindError::Verify)?;
    bind_proved_identity(peer, &bound, path_table, store, now_ms)?;
    let part_b = cached.part_b.to_bytes();
    let checked = bind_verified_part_b(&part_b, peer, challenge, path_table, store, now_ms)?;
    Ok(CachedBound {
        from_owner: checked.from_owner,
        row: min_store::bundle_cache::CachedBundle {
            dest_hash: peer,
            core_pub: cached.core_pub,
            part_a: cached.part_a.to_bytes(),
            part_b,
            valid_until: checked.valid_until,
        },
    })
}

/// TASK-170 §3.0 future ceiling: the latest `valid_until` an honest part B
/// has at `now_secs` — a slot is valid for `T` from its issue, and the
/// owner's clock may run ahead by the skew.
pub fn part_b_ceiling(now_secs: u64) -> u64 {
    now_secs + PREKEY_ROTATION_PERIOD_SECS + PAIR_CLOCK_SKEW_SECS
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
    /// TASK-170 §3.0 future ceiling: no honest slot is valid this far ahead.
    #[error("part B valid until {valid_until}, past the future ceiling {ceiling}")]
    Future { valid_until: u64, ceiling: u64 },
    /// TASK-170 §3.0 forward-only: part B not proven to come from the owner
    /// is older than the held one.
    #[error("part B valid until {got} rolls back the held {held}")]
    Rollback { held: u64, got: u64 },
    #[error("persist не удался: {0}")]
    Store(String),
}

// ---------------------------------------------------------------------------
// ONBOARD-1-NFC: визитка «в один носитель»
// ---------------------------------------------------------------------------

/// Магический байт визитки. Продолжает ряд `0xC2` (запрос) / `0xC3` (часть А) /
/// `0xC4` (часть Б), но НА ПРОВОД НЕ ВЫХОДИТ: это контейнер для носителя
/// (NFC, файл, ссылка), а не пакет Reticulum.
pub const INTRO_CARD_MAGIC: u8 = 0xC5;

/// Версия контейнера визитки. `PREKEY-ROTATION` S2: 2 — the card embeds
/// part B ver=3 (5003 B); a ver=1 card carries a retired part B and is refused.
pub const INTRO_CARD_VER: u8 = 2;

/// Потолок display-имени в визитке. Имя НЕ входит в проверяемый материал
/// (`name_hash` частей А/Б — это хеш аспектов destination, а не имени
/// пользователя) ⇒ оно ровно так же непроверяемо, как `name=` в контакт-QR.
/// Потолок нужен, чтобы размер визитки был ограничен сверху.
pub const INTRO_CARD_NAME_MAX: usize = 64;

/// Длина визитки без хвоста имени: magic ‖ ver ‖ адрес ‖ core ‖ А ‖ Б ‖ name_len.
pub const INTRO_CARD_FIXED_LEN: usize = 1
    + 1
    + ADDRESS_LEN
    + min_identity::CORE_PUBLIC_LEN
    + PQ_BUNDLE_PART_A_WIRE_LEN
    + PQ_BUNDLE_PART_B_WIRE_LEN
    + 1;

/// Результат приёма визитки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntroCardBound {
    /// Адрес пира — тот, что визитка сама и доказывает.
    pub dest_hash: [u8; ADDRESS_LEN],
    /// Непроверяемая UI-метка из визитки (может быть пустой).
    pub display_name: String,
}

#[derive(Debug, Error)]
pub enum IntroCardError {
    #[error("визитка не разобрана: {0}")]
    Malformed(String),
    /// Core-ключи в визитке не сходятся с её же адресом. Единственное, что
    /// делает визитку самопроверяемой: подменить ключи, сохранив адрес, нельзя.
    #[error("визитка отвергнута: {0}")]
    Verify(PqBundleError),
    #[error("persist не удался: {0}")]
    Store(String),
    /// `ONBOARD-1`: пре-ключ визитки старше `valid_until + PREKEY_GRACE_SECS` —
    /// эпоха, которой он подписан, уже вышла у пира из grace-окна
    /// ([`OfflinePrekeyStore::rotate_if_due`] стирает такой seed), и сообщение,
    /// запечатанное на неё, никогда не откроется. Раньше (до `PREKEY-ROTATION`
    /// S2) это было структурно невозможно: пре-ключ выводился из identity-seed'а
    /// и не протухал. Явный отказ здесь — и есть деградация «протух ⇒ за
    /// свежим в announce»: тихая запись мёртвого ключа привела бы к
    /// «отправил — не дошло», неотличимому от зависания.
    #[error(
        "визитка отвергнута: пре-ключ протух {valid_until}+{grace} < {now} — нужна свежая ссылка"
    )]
    Expired {
        valid_until: u64,
        grace: u64,
        now: u64,
    },
}

/// Собрать СВОЮ визитку целиком: адрес, core-ключи, часть А и часть Б.
///
/// Зачем всё в одном: части А/Б самопроверяемы только против адреса И
/// core-ключей, а у того, кто видит нас впервые, ни того ни другого нет. По
/// эфиру core-ключи приезжают отдельным announce (187 Б), и разделение там
/// оправдано — экономит эфир. У носителя вроде NFC потолка ёмкости нет, и
/// разделение превратилось бы в требование «сначала дождись announce».
///
/// Freshness is drawn here. `PREKEY-ROTATION` S2: the signed prekey `spk` is
/// the caller's current epoch ([`load_own_prekeys`]); it is no longer derived
/// from the identity seed.
pub fn build_own_intro_card(
    me: &PrivateIdentity,
    my_dest: &Destination,
    spk: &PrekeyPublic,
    display_name: &str,
) -> Vec<u8> {
    let freshness = crate::handlers::generate_random_hash();

    // Имя режется по ГРАНИЦЕ СИМВОЛА, а не по байту: обрыв внутри UTF-8
    // последовательности сделал бы визитку неразбираемой на приёме.
    let mut name = String::new();
    for ch in display_name.chars() {
        if name.len() + ch.len_utf8() > INTRO_CARD_NAME_MAX {
            break;
        }
        name.push(ch);
    }

    let mut out = Vec::with_capacity(INTRO_CARD_FIXED_LEN + name.len());
    out.push(INTRO_CARD_MAGIC);
    out.push(INTRO_CARD_VER);
    out.extend_from_slice(&my_dest.hash);
    out.extend_from_slice(&me.public().to_bytes());
    out.extend_from_slice(&build_own_part_a(me, my_dest));
    out.extend_from_slice(&build_own_part_b(me, my_dest, spk, freshness));
    out.push(name.len() as u8);
    out.extend_from_slice(name.as_bytes());
    out
}

/// Проверить визитку и положить пира в `known_destinations` — вместе с
/// офлайновым пре-ключом.
///
/// Проверка ровно та же, что на проводе, и в том же порядке: часть А сверяется
/// с адресом визитки, часть Б — с уже привязанной личностью. Разница лишь в
/// том, что core-ключи берутся из самой визитки, а не из `path_table` —
/// подставить их нельзя, адрес пересчитывается из них же.
pub fn bind_verified_intro_card(
    raw: &[u8],
    store: &min_store::Store,
    now_ms: i64,
) -> Result<IntroCardBound, IntroCardError> {
    if raw.len() < INTRO_CARD_FIXED_LEN {
        return Err(IntroCardError::Malformed(format!(
            "визитка короче {INTRO_CARD_FIXED_LEN} Б (получено {})",
            raw.len()
        )));
    }
    if raw[0] != INTRO_CARD_MAGIC {
        return Err(IntroCardError::Malformed(format!(
            "чужой magic 0x{:02x}",
            raw[0]
        )));
    }
    if raw[1] != INTRO_CARD_VER {
        return Err(IntroCardError::Malformed(format!(
            "версия {} не поддерживается",
            raw[1]
        )));
    }

    let mut cur = 2;
    let mut dest_hash = [0u8; ADDRESS_LEN];
    dest_hash.copy_from_slice(&raw[cur..cur + ADDRESS_LEN]);
    cur += ADDRESS_LEN;

    let core = PublicIdentity::from_bytes(&raw[cur..cur + min_identity::CORE_PUBLIC_LEN])
        .map_err(|e| IntroCardError::Malformed(format!("core-ключи: {e}")))?;
    cur += min_identity::CORE_PUBLIC_LEN;

    let part_a_raw = &raw[cur..cur + PQ_BUNDLE_PART_A_WIRE_LEN];
    cur += PQ_BUNDLE_PART_A_WIRE_LEN;
    let part_b_raw = &raw[cur..cur + PQ_BUNDLE_PART_B_WIRE_LEN];
    cur += PQ_BUNDLE_PART_B_WIRE_LEN;

    let name_len = raw[cur] as usize;
    cur += 1;
    if raw.len() != cur + name_len {
        return Err(IntroCardError::Malformed(format!(
            "хвост имени {name_len} Б не сходится с длиной визитки {}",
            raw.len()
        )));
    }
    let display_name = String::from_utf8(raw[cur..cur + name_len].to_vec())
        .map_err(|e| IntroCardError::Malformed(format!("имя не UTF-8: {e}")))?;

    let part_a = PqBundlePartA::from_bytes(part_a_raw).map_err(IntroCardError::Verify)?;
    let bound = part_a
        .verify(&dest_hash, &core)
        .map_err(IntroCardError::Verify)?;

    let part_b = PqBundlePartB::from_bytes(part_b_raw).map_err(IntroCardError::Verify)?;
    let prekey = part_b
        .verify(&dest_hash, &bound)
        .map_err(IntroCardError::Verify)?;

    // `ONBOARD-1`: визитка — офлайн-носитель, читаемый спустя дни или недели
    // после выпуска ("показал QR, ушёл, пишу"), в отличие от живого провода,
    // где часть Б всегда сервится текущей эпохой (`serve_own_part_b` ротирует
    // ДО подписи). Grace-окно — тот же порог, которым сам пир стирает seed
    // (`OfflinePrekeyStore::rotate_if_due`): после него эпоха у пира уже
    // недоступна, и молчаливая запись такого пре-ключа выглядела бы снаружи
    // как «отправил — не дошло», без единого сигнала о причине.
    let now_secs = u64::try_from(now_ms).unwrap_or(0) / 1000;
    let dead_since = prekey.valid_until.saturating_add(PREKEY_GRACE_SECS);
    if now_secs > dead_since {
        return Err(IntroCardError::Expired {
            valid_until: prekey.valid_until,
            grace: PREKEY_GRACE_SECS,
            now: now_secs,
        });
    }

    // Одна запись, а не две: обе части проверены до записи, поэтому
    // промежуточного состояния «личность есть, пре-ключа нет» тут не бывает.
    // Существующие next_hop/hops сохраняются — визитка про маршрут не знает.
    let row = store
        .known_dest_get(dest_hash)
        .map_err(|e| IntroCardError::Store(e.to_string()))?;
    let (next_hop, hops) = match &row {
        Some(r) => (r.next_hop, r.hops),
        None => (None, 0),
    };
    store
        .known_dest_upsert(&min_store::known_dest::KnownDest {
            dest_hash,
            identity_pub: bound.stored_bytes(),
            next_hop,
            hops,
            last_seen_ms: now_ms,
            prekey: Some(stored_prekey(&prekey)),
        })
        .map_err(|e| IntroCardError::Store(e.to_string()))?;

    Ok(IntroCardBound {
        dest_hash,
        display_name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_ratchet::pqxdh::derive_static_mlkem_from_seed;
    use min_ratchet::prekey_rotation::LegacyEpochZero;
    use min_store::known_dest::KnownDest;

    /// Unix seconds at which test peers issue their first prekey epoch.
    const T0: u64 = 1_800_000_000;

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
            want: PqBundleWant::Verify,
            created_at: t0,
            phase: BundlePullPhase::AwaitingBundle {
                req_wire: vec![0xC2],
                last_req_sent: t0,
                attempts: 0,
            },
            lr_wire: Vec::new(),
            challenge: [0; FRESHNESS_LEN],
            last_lr_sent: t0,
            last_progress: t0,
            part_a: None,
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
        spk: PrekeyPublic,
    }

    fn peer() -> Peer {
        let priv_id = PrivateIdentity::generate();
        let dest = Destination::single_input(&priv_id.public(), "lxmf", &["delivery"]).unwrap();
        let spk = OfflinePrekeyStore::new(T0).current();
        Peer { priv_id, dest, spk }
    }

    /// The stored form a sender must end up with for this signed prekey.
    fn stored(spk: &PrekeyPublic) -> PeerPrekey {
        PeerPrekey {
            x25519_pub: spk.x25519_pub,
            mlkem_ek: spk.mlkem_ek.to_vec(),
            valid_until: spk.valid_until,
        }
    }

    impl Peer {
        fn part_a_wire(&self) -> Vec<u8> {
            build_own_part_a(&self.priv_id, &self.dest)
        }
        fn part_b_wire(&self) -> Vec<u8> {
            build_own_part_b(&self.priv_id, &self.dest, &self.spk, [0x5A; FRESHNESS_LEN])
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
                prekey: None,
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

        bind_verified_part_a(&p.part_a_wire(), p.dest.hash, &mut table, &store, 9_000).unwrap();
        bind_verified_part_b(
            &p.part_b_wire(),
            p.dest.hash,
            &NO_CHALLENGE,
            &table,
            &store,
            NOW_MS,
        )
        .unwrap();

        // Диск: строка стала bound, пре-ключ появился, путь НЕ затёрт.
        let row = store.known_dest_get(p.dest.hash).unwrap().unwrap();
        assert!(row.is_pq_bound());
        assert_eq!(row.prekey, Some(stored(&p.spk)));
        assert_eq!(row.next_hop, Some([0x42; ADDRESS_LEN]));
        assert_eq!(row.hops, 3);
        assert_eq!(row.last_seen_ms, NOW_MS);

        // RAM: тот же процесс больше не считает пира core-only (иначе A4
        // дёргал бы подтяжку по кругу до рестарта).
        let entry = table.get(&p.dest.hash).unwrap();
        assert!(entry.is_pq_bound());
        assert_eq!(entry.identity_hash(), Some(p.dest.identity_hash));
        assert_eq!(entry.hops, 3);
    }

    /// A challenge no test part B carries (they use `0x5A`).
    const NO_CHALLENGE: [u8; FRESHNESS_LEN] = [0xEE; FRESHNESS_LEN];

    /// The scene's clock: the prekeys under test are issued at [`T0`].
    const NOW_MS: i64 = (T0 * 1000) as i64;

    /// A peer whose part A is bound, ready for part B binds.
    fn bound_peer(store: &min_store::Store, table: &mut PathTable) -> Peer {
        let p = peer();
        seed_core_only(store, table, &p, 1);
        bind_verified_part_a(&p.part_a_wire(), p.dest.hash, table, store, 9_000).unwrap();
        p
    }

    fn part_b_of(p: &Peer, spk: &PrekeyPublic, freshness: [u8; FRESHNESS_LEN]) -> Vec<u8> {
        build_own_part_b(&p.priv_id, &p.dest, spk, freshness)
    }

    fn held_prekey(store: &min_store::Store, p: &Peer) -> Option<PeerPrekey> {
        store.known_dest_get(p.dest.hash).unwrap().unwrap().prekey
    }

    /// TASK-170 §3.0 future ceiling: an honest slot is never valid more than
    /// `T` ahead, so part B past `now + T + PAIR_CLOCK_SKEW` is refused —
    /// from any source, the owner included.
    #[test]
    fn part_b_from_beyond_the_future_ceiling_is_refused() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = bound_peer(&store, &mut table);
        let ahead = OfflinePrekeyStore::new(T0 + PAIR_CLOCK_SKEW_SECS + 60).current();
        let challenge = [0x33; FRESHNESS_LEN];

        let err = bind_verified_part_b(
            &part_b_of(&p, &ahead, challenge),
            p.dest.hash,
            &challenge,
            &table,
            &store,
            NOW_MS,
        )
        .unwrap_err();
        assert!(matches!(err, BundleBindError::Future { .. }), "{err:?}");
        assert_eq!(held_prekey(&store, &p), None);

        // At the edge of the skew the owner's slot is accepted.
        let inside = OfflinePrekeyStore::new(T0 + PAIR_CLOCK_SKEW_SECS).current();
        bind_verified_part_b(
            &part_b_of(&p, &inside, challenge),
            p.dest.hash,
            &challenge,
            &table,
            &store,
            NOW_MS,
        )
        .unwrap();
        assert_eq!(held_prekey(&store, &p), Some(stored(&inside)));
    }

    /// TASK-170 §3.0 forward-only: a part B not proven to come from the owner
    /// never rolls `valid_until` back, and an equal one changes nothing.
    #[test]
    fn relayed_part_b_only_moves_forward() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = bound_peer(&store, &mut table);
        let newer = OfflinePrekeyStore::new(T0 + 3600).current();
        let older = OfflinePrekeyStore::new(T0).current();
        let same_epoch = OfflinePrekeyStore::new(T0 + 3600).current();
        assert_eq!(newer.valid_until, same_epoch.valid_until);
        assert_ne!(newer.x25519_pub, same_epoch.x25519_pub);

        let bind = |spk: &PrekeyPublic| {
            bind_verified_part_b(
                &part_b_of(&p, spk, [0x5A; FRESHNESS_LEN]),
                p.dest.hash,
                &NO_CHALLENGE,
                &table,
                &store,
                NOW_MS,
            )
        };
        bind(&newer).unwrap();
        let err = bind(&older).unwrap_err();
        assert!(matches!(err, BundleBindError::Rollback { .. }), "{err:?}");
        assert_eq!(held_prekey(&store, &p), Some(stored(&newer)));

        bind(&same_epoch).unwrap();
        assert_eq!(
            held_prekey(&store, &p),
            Some(stored(&newer)),
            "an equal valid_until changes nothing"
        );
    }

    fn cached_of(p: &Peer, spk: &PrekeyPublic, freshness: [u8; FRESHNESS_LEN]) -> Vec<u8> {
        PqBundleCached {
            core_pub: p.priv_id.public().to_bytes(),
            part_a: PqBundlePartA::build(&p.priv_id, &p.dest),
            part_b: PqBundlePartB::from_bytes(&part_b_of(p, spk, freshness)).unwrap(),
        }
        .to_bytes()
    }

    /// TASK-170 §3.0: a cache answer binds a peer this node knew only by
    /// address — its identity with no path, and its prekey.
    #[test]
    fn a_cache_answer_binds_a_peer_known_by_address_alone() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = peer();
        let bound = bind_verified_cached(
            &cached_of(&p, &p.spk, [0x5A; FRESHNESS_LEN]),
            p.dest.hash,
            &NO_CHALLENGE,
            &mut table,
            &store,
            NOW_MS,
        )
        .unwrap();
        assert!(!bound.from_owner, "a relayed answer");
        assert_eq!(bound.row.valid_until, p.spk.valid_until);
        assert_eq!(bound.row.core_pub, p.priv_id.public().to_bytes());
        let row = store.known_dest_get(p.dest.hash).unwrap().unwrap();
        assert!(row.is_pq_bound());
        assert_eq!(row.hops, NO_PATH_HOPS, "no path seeded from a cache");
        assert_eq!(row.prekey, Some(stored(&p.spk)));

        let other = peer();
        let row_of = |store: &min_store::Store| {
            store
                .known_dest_get(p.dest.hash)
                .unwrap()
                .map(|r| (r.identity_pub, r.prekey))
        };
        let before = row_of(&store);
        let err = bind_verified_cached(
            &cached_of(&other, &other.spk, [0x5A; FRESHNESS_LEN]),
            p.dest.hash,
            &NO_CHALLENGE,
            &mut table,
            &store,
            NOW_MS,
        )
        .unwrap_err();
        assert!(matches!(err, BundleBindError::Verify(_)), "{err:?}");
        assert!(store.known_dest_get(other.dest.hash).unwrap().is_none());
        assert_eq!(
            row_of(&store),
            before,
            "another address's answer leaves the peer's row as it was"
        );
    }

    /// TASK-170 §3.0: a cache answer moves part B forward only, unless the
    /// owner answered with the challenge.
    #[test]
    fn a_cache_answer_moves_part_b_forward_unless_the_owner_answers() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = peer();
        let newer = OfflinePrekeyStore::new(T0 + 3600).current();
        let older = OfflinePrekeyStore::new(T0).current();
        let challenge = [0x33; FRESHNESS_LEN];
        let mut bind = |spk: &PrekeyPublic, freshness| {
            bind_verified_cached(
                &cached_of(&p, spk, freshness),
                p.dest.hash,
                &challenge,
                &mut table,
                &store,
                NOW_MS,
            )
        };
        assert!(!bind(&newer, [0x5A; FRESHNESS_LEN]).unwrap().from_owner);
        let err = bind(&older, [0x5A; FRESHNESS_LEN]).unwrap_err();
        assert!(matches!(err, BundleBindError::Rollback { .. }), "{err:?}");
        assert!(
            bind(&older, challenge).unwrap().from_owner,
            "the owner answered"
        );
        assert_eq!(held_prekey(&store, &p), Some(stored(&older)));
    }

    /// TASK-170 §3.0 exception: part B carrying the challenge of this pull
    /// was issued by the owner after the request, and replaces the held one
    /// whatever its `valid_until` — otherwise part B from the owner's own
    /// run-ahead clock (or a restore from backup) locks the real one out.
    #[test]
    fn part_b_with_the_pull_challenge_replaces_a_later_one() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = bound_peer(&store, &mut table);
        let newer = OfflinePrekeyStore::new(T0 + 3600).current();
        let older = OfflinePrekeyStore::new(T0).current();
        let challenge = [0x77; FRESHNESS_LEN];

        for (spk, freshness) in [(&newer, [0x5A; FRESHNESS_LEN]), (&older, challenge)] {
            bind_verified_part_b(
                &part_b_of(&p, spk, freshness),
                p.dest.hash,
                &challenge,
                &table,
                &store,
                NOW_MS,
            )
            .unwrap();
        }
        assert_eq!(held_prekey(&store, &p), Some(stored(&older)));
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

        let err = bind_verified_part_a(
            &attacker.part_a_wire(),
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
        assert!(row.prekey.is_none());
        assert!(!table.get(&victim.dest.hash).unwrap().is_pq_bound());
    }

    /// Про пира, о котором не известно ничего, проверять бандл не против чего —
    /// это честный отказ, а не молчаливая запись «на веру».
    #[test]
    fn unknown_peer_is_an_honest_failure() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = peer();
        let err = bind_verified_part_a(&p.part_a_wire(), p.dest.hash, &mut table, &store, 9_000)
            .expect_err("без core-ключей проверка невозможна");
        assert!(matches!(err, BundleBindError::UnknownPeer { .. }));
        assert!(store.known_dest_get(p.dest.hash).unwrap().is_none());
    }

    /// A propagation node's identity with both of its destinations, as
    /// `node_loop` holds them: `(identity, delivery, propagation)`.
    fn prop_node() -> (PrivateIdentity, Destination, Destination) {
        let id = PrivateIdentity::generate();
        let delivery = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        let prop = Destination::single_input(&id.public(), "lxmf", &["propagation"]).unwrap();
        (id, delivery, prop)
    }

    fn core_of(id: &PrivateIdentity) -> PublicIdentity {
        PublicIdentity::from_bytes(&id.public().to_bytes()).unwrap()
    }

    /// Record `core` under `addr` the way a core-only announce leaves it: a
    /// TOFU binding that only a bundle can confirm or refute.
    fn seed_core_at(
        store: &min_store::Store,
        table: &mut PathTable,
        addr: [u8; ADDRESS_LEN],
        core: &PublicIdentity,
    ) {
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: addr,
                identity_pub: core.stored_bytes(),
                next_hop: None,
                hops: 1,
                last_seen_ms: 1_000,
                prekey: None,
            })
            .unwrap();
        table.seed(
            addr,
            PathEntry {
                public_identity: core.clone(),
                hops: 1,
                transport_id: None,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
    }

    /// `PROP-PEER-KEY-FROM-BUNDLE`, serving side: the propagation address
    /// answers part A and never part B; the delivery address keeps both.
    #[test]
    fn propagation_address_answers_part_a_only() {
        let (_, delivery, prop) = prop_node();
        let pick = |wanted: &[u8; ADDRESS_LEN], want| {
            own_bundle_dest(wanted, want, &delivery, Some(&prop)).map(|d| d.hash)
        };
        assert_eq!(pick(&prop.hash, PqBundleWant::Verify), Some(prop.hash));
        assert_eq!(
            pick(&prop.hash, PqBundleWant::Prekey),
            None,
            "part B is never served for the propagation address"
        );
        assert_eq!(
            pick(&delivery.hash, PqBundleWant::Verify),
            Some(delivery.hash)
        );
        assert_eq!(
            pick(&delivery.hash, PqBundleWant::Prekey),
            Some(delivery.hash)
        );
        // TASK-170 §3.0: a cache answer carries part B, so it follows part B.
        assert_eq!(pick(&prop.hash, PqBundleWant::Cached), None);
        assert_eq!(
            pick(&delivery.hash, PqBundleWant::Cached),
            Some(delivery.hash)
        );
    }

    #[test]
    fn foreign_address_and_a_node_without_propagation_answer_nothing() {
        let (_, delivery, prop) = prop_node();
        let (_, _, other_prop) = prop_node();
        for want in [
            PqBundleWant::Verify,
            PqBundleWant::Prekey,
            PqBundleWant::Cached,
        ] {
            assert!(own_bundle_dest(&other_prop.hash, want, &delivery, Some(&prop)).is_none());
            assert!(
                own_bundle_dest(&prop.hash, want, &delivery, None).is_none(),
                "a node that is not a propagation node does not answer for that address"
            );
        }
    }

    /// Verifying side: part A served for the propagation address binds against
    /// exactly that address, where a later peer session reads it. Part A of the
    /// same node's delivery address does not: it carries the delivery
    /// `name_hash`, so a server that built part A with the wrong name would be
    /// refused here.
    #[test]
    fn propagation_part_a_binds_only_against_the_propagation_address() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let (bob, bob_delivery, bob_prop) = prop_node();
        seed_core_at(&store, &mut table, bob_prop.hash, &core_of(&bob));

        let err = bind_verified_part_a(
            &build_own_part_a(&bob, &bob_delivery),
            bob_prop.hash,
            &mut table,
            &store,
            9_000,
        )
        .expect_err("part A of the delivery address must not bind to the propagation address");
        assert!(
            matches!(err, BundleBindError::Verify(PqBundleError::AddressMismatch)),
            "got: {err}"
        );
        assert!(!store
            .known_dest_get(bob_prop.hash)
            .unwrap()
            .unwrap()
            .is_pq_bound());

        let proved = bind_verified_part_a(
            &build_own_part_a(&bob, &bob_prop),
            bob_prop.hash,
            &mut table,
            &store,
            9_000,
        )
        .expect("part A of the propagation address binds to it");
        assert_eq!(proved.hash(), bob_prop.identity_hash);
        let row = store.known_dest_get(bob_prop.hash).unwrap().unwrap();
        assert!(row.is_pq_bound());
        assert_eq!(row.prekey, None);
        assert_eq!(
            bound_identity(&bob_prop.hash, &table, Some(&store)).map(|id| id.hash()),
            Some(bob_prop.identity_hash),
            "the bound key is where the node reads a peer's proved identity"
        );
    }

    /// F7's attack: Mallory announced Bob's propagation address with her own
    /// core keys, and the TOFU slot is hers. Neither her own part A nor Bob's
    /// genuine one (public bytes, replayable) binds under her core keys: the
    /// address recomputes from the core keys AND the ML-DSA key together.
    #[test]
    fn hijacked_propagation_address_is_refuted_by_part_a() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let (bob, _, bob_prop) = prop_node();
        let (mallory, _, mallory_prop) = prop_node();
        seed_core_at(&store, &mut table, bob_prop.hash, &core_of(&mallory));

        for (label, wire) in [
            (
                "Mallory's own part A",
                build_own_part_a(&mallory, &mallory_prop),
            ),
            ("Bob's part A replayed", build_own_part_a(&bob, &bob_prop)),
        ] {
            let err = bind_verified_part_a(&wire, bob_prop.hash, &mut table, &store, 9_000)
                .expect_err(label);
            assert!(
                matches!(err, BundleBindError::Verify(PqBundleError::AddressMismatch)),
                "{label}: {err}"
            );
        }
        assert!(!store
            .known_dest_get(bob_prop.hash)
            .unwrap()
            .unwrap()
            .is_pq_bound());
    }

    /// Requesting side: once part A of a propagation address is bound, part B
    /// is not asked for — it would never be answered.
    #[test]
    fn part_b_is_not_asked_of_a_propagation_address() {
        let (bob, bob_delivery, bob_prop) = prop_node();
        assert!(!serves_prekey(&bob_prop.hash, &bob.public()));
        assert!(
            serves_prekey(&bob_delivery.hash, &bob.public()),
            "the delivery address keeps its part B"
        );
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
        bind_verified_part_a(&p.part_a_wire(), p.dest.hash, &mut table, &store, 9_000).unwrap();
        bind_verified_part_b(
            &p.part_b_wire(),
            p.dest.hash,
            &NO_CHALLENGE,
            &table,
            &store,
            NOW_MS,
        )
        .unwrap();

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
        bind_verified_part_a(&p.part_a_wire(), p.dest.hash, &mut table, &store, 9_000).unwrap();
        bind_verified_part_b(
            &p.part_b_wire(),
            p.dest.hash,
            &NO_CHALLENGE,
            &table,
            &store,
            NOW_MS,
        )
        .unwrap();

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
        let wire = p.part_a_wire();
        assert!(is_pq_bundle_part_a_payload(&wire));

        // Чужой payload, случайно начавшийся с 0xC1, бандлом не считается.
        let mut lxmf_like = vec![0u8; 512];
        lxmf_like[0] = PQ_BUNDLE_PART_A_PREFIX;
        assert!(!is_pq_bundle_part_a_payload(&lxmf_like));
        // …и наоборот: правильная длина с чужим тегом — тоже не бандл.
        let mut wrong_tag = wire.clone();
        wrong_tag[0] = min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX;
        assert!(!is_pq_bundle_part_a_payload(&wrong_tag));

        assert!(!is_pq_bundle_part_a_payload(&[]));
    }

    // -- PREKEY-ROTATION S2 -------------------------------------------------

    /// TASK-170 §3.0: the owner answers `want = Cached` for its own address,
    /// so an asker has one receive path whoever answers. The answer verifies
    /// for the delivery address with no prior knowledge of the owner, and its
    /// part B is the epoch the serve rotated to, as with plain part B.
    #[test]
    fn own_cached_answer_verifies_and_carries_the_rotated_spk() {
        let owner = peer();
        let store = min_store::Store::open_in_memory().unwrap();
        let mut own = OfflinePrekeyStore::new(T0);
        let wire = serve_own_cached(
            &owner.priv_id,
            &owner.dest,
            &mut own,
            &store,
            T0 + PREKEY_ROTATION_PERIOD_SECS,
            [0x5A; FRESHNESS_LEN],
        );
        assert_eq!(own.current().epoch, 2, "serve rotated before signing");

        let cached = PqBundleCached::from_bytes(&wire).expect("parse");
        assert_eq!(cached.address(), Ok(owner.dest.hash));
        let (bound, prekey) = cached.verify(&owner.dest.hash).expect("verify");
        assert!(bound.is_pq_bound());
        assert_eq!(stored_prekey(&prekey), stored(&own.current()));
    }

    /// T4: the key a sender binds from part B is the receiver's CURRENT rotated
    /// epoch, and an envelope sealed to it still opens after the receiver has
    /// rotated once more. Part B is produced by the node's own serve function,
    /// which rotates first: at `T0 + T` epoch 1 is due, so what goes out is
    /// epoch 2.
    #[test]
    fn sender_binds_the_rotated_spk_and_its_envelope_opens_after_rotation() {
        let receiver = peer();
        let receiver_store = min_store::Store::open_in_memory().unwrap();
        let mut own = OfflinePrekeyStore::new(T0);
        let served_at = T0 + PREKEY_ROTATION_PERIOD_SECS;
        let wire_b = serve_own_part_b(
            &receiver.priv_id,
            &receiver.dest,
            &mut own,
            &receiver_store,
            served_at,
            [0x5A; FRESHNESS_LEN],
        );
        let current = own.current();
        assert_eq!(
            current.epoch, 2,
            "serve rotated the due epoch before signing"
        );

        let sender_store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        seed_core_only(&sender_store, &mut table, &receiver, 1);
        bind_verified_part_a(
            &receiver.part_a_wire(),
            receiver.dest.hash,
            &mut table,
            &sender_store,
            9_000,
        )
        .unwrap();
        bind_verified_part_b(
            &wire_b,
            receiver.dest.hash,
            &NO_CHALLENGE,
            &table,
            &sender_store,
            (served_at * 1000) as i64,
        )
        .unwrap();

        let bound = sender_store
            .known_dest_prekey(receiver.dest.hash)
            .unwrap()
            .expect("part B bound a prekey");
        assert_eq!(bound, stored(&current), "sender holds the current epoch");

        let ek: [u8; min_ratchet::pqxdh::MLKEM1024_EK_LEN] =
            bound.mlkem_ek.as_slice().try_into().unwrap();
        let envelope = min_ratchet::offline_envelope::seal_offline_envelope(
            &receiver.dest.hash,
            &bound.x25519_pub,
            &ek,
            b"sealed to the rotated spk",
        )
        .unwrap();

        let outcome = rotate_own_prekeys(
            &mut own,
            &receiver_store,
            served_at + PREKEY_ROTATION_PERIOD_SECS,
        );
        assert_eq!(
            outcome.rotated_to,
            Some(3),
            "receiver rotated again before opening"
        );

        let (legacy_dk, _) =
            derive_static_mlkem_from_seed(&receiver.priv_id.mlkem_derivation_seed());
        let opened = own
            .open_offline_envelope(
                LegacyEpochZero {
                    me: &receiver.priv_id,
                    mlkem_dk: &legacy_dk,
                },
                &envelope,
            )
            .expect("an epoch in grace opens the envelope");
        assert_eq!(
            opened.epoch, 2,
            "opened by the served epoch, not by epoch 0"
        );
        assert_eq!(opened.body, b"sealed to the rotated spk");
    }

    /// DB file path for a store that really persists the sidecar.
    fn file_store_path(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "min-node-own-prekeys-{tag}-{}-{:?}.db",
            std::process::id(),
            std::thread::current().id()
        ))
    }

    /// T7: boot finds slots whose current epoch is overdue, rotates to epoch 2
    /// and persists it — re-reading the sidecar shows epoch 2, not epoch 1.
    #[test]
    fn boot_rotates_an_overdue_sidecar_and_persists_it() {
        let db = file_store_path("boot");
        let sidecar = min_store::own_prekeys::own_prekeys_path_for(&db);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&sidecar);
        let store = min_store::Store::open(&db, None).unwrap();
        store
            .own_prekeys_save(&OfflinePrekeyStore::new(T0).to_bytes())
            .unwrap();

        let (own, unsaved) = boot_own_prekeys(&store, T0 + PREKEY_ROTATION_PERIOD_SECS + 1);
        assert!(!unsaved);
        assert_eq!(own.current().epoch, 2, "boot rotated the overdue epoch");

        let reread =
            OfflinePrekeyStore::from_bytes(&store.own_prekeys_load().unwrap().unwrap()).unwrap();
        assert_eq!(
            reread.current().epoch,
            2,
            "the rotation reached the sidecar"
        );
        assert_eq!(reread.current(), own.current());

        drop(store);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&sidecar);
    }

    /// Step 4г (§3.0, arm (м″)): the owner's clock went back — the sidecar's
    /// current epoch was issued more than the skew ahead of `now`. Boot issues
    /// a fresh epoch at once and persists it, rather than waiting out the
    /// drift; the old slot stays, it opens until its own `accept_until`.
    #[test]
    fn boot_reissues_an_epoch_from_the_future_and_persists_it() {
        let db = file_store_path("clock-back");
        let sidecar = min_store::own_prekeys::own_prekeys_path_for(&db);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&sidecar);
        let store = min_store::Store::open(&db, None).unwrap();
        let ahead = T0 + min_ratchet::pair_secret::PAIR_CLOCK_SKEW_SECS + 1;
        store
            .own_prekeys_save(&OfflinePrekeyStore::new(ahead).to_bytes())
            .unwrap();

        let (own, unsaved) = boot_own_prekeys(&store, T0);
        assert!(!unsaved);
        assert_eq!(
            own.live_epochs(),
            vec![1, 2],
            "a fresh epoch, the old one kept"
        );
        let reread =
            OfflinePrekeyStore::from_bytes(&store.own_prekeys_load().unwrap().unwrap()).unwrap();
        assert_eq!(
            reread.current(),
            own.current(),
            "the reissue reached the sidecar"
        );

        drop(store);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&sidecar);
    }

    /// Step 4г (§7.3 "dead SPK"): a node booted locked issues a fresh epoch
    /// in memory and says so; on unlock the epoch is laid over the slots the
    /// sidecar already held and persisted, so the slots handed out before
    /// and the one handed out while locked all open after a restart.
    #[test]
    fn an_epoch_issued_while_locked_reaches_the_sidecar_on_unlock() {
        let db = file_store_path("locked-boot");
        let sidecar = min_store::own_prekeys::own_prekeys_path_for(&db);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&sidecar);
        let dek = [0x5D; 32];
        let mut store = min_store::Store::open(&db, Some(dek)).unwrap();
        let before = OfflinePrekeyStore::new(T0);
        let before_key = before.current().mlkem_ek;
        store.own_prekeys_save(&before.to_bytes()).unwrap();
        store.lock();

        let (mut own, unsaved) = boot_own_prekeys(&store, T0 + 60);
        assert!(unsaved, "locked: the epoch lives in memory only");
        let locked_key = own.current().mlkem_ek;
        assert_ne!(locked_key, before_key, "a fresh epoch, not the disk one");
        assert!(
            !settle_own_prekeys(&mut own, &store, T0 + 60),
            "still locked: nothing to settle"
        );

        store.unlock(dek);
        assert!(settle_own_prekeys(&mut own, &store, T0 + 120));
        assert_eq!(own.live_epochs(), vec![1, 2]);
        assert_eq!(
            own.current().mlkem_ek,
            locked_key,
            "the handed-out epoch stays current"
        );
        let reread =
            OfflinePrekeyStore::from_bytes(&store.own_prekeys_load().unwrap().unwrap()).unwrap();
        assert_eq!(reread.live_epochs(), vec![1, 2]);
        assert_eq!(reread.current(), own.current(), "on disk");

        let (_, unsaved) = boot_own_prekeys(&store, T0 + 180);
        assert!(!unsaved, "an unlocked boot persists or reads the sidecar");
        drop(store);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&sidecar);
    }

    /// TASK-221: a node locked past the life of its prekey still issues one
    /// that can carry a new pair — in memory, owed to the sidecar.
    #[test]
    fn a_locked_node_rotates_in_memory_past_the_life_of_its_prekey() {
        use min_ratchet::pair_secret::prekey_fits_pair;
        use min_ratchet::prekey_rotation::PREKEY_GRACE_SECS;
        let db = file_store_path("locked-rotate");
        let sidecar = min_store::own_prekeys::own_prekeys_path_for(&db);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&sidecar);
        let dek = [0x5E; 32];
        let mut store = min_store::Store::open(&db, Some(dek)).unwrap();
        store
            .own_prekeys_save(&OfflinePrekeyStore::new(T0).to_bytes())
            .unwrap();
        let mut own = load_own_prekeys(&store, T0).unwrap();
        store.lock();

        let late = T0 + PREKEY_ROTATION_PERIOD_SECS + PREKEY_GRACE_SECS;
        assert!(
            !prekey_fits_pair(own.current().valid_until, late),
            "scene: the loaded prekey carries no new pair"
        );
        let mut unsaved = false;
        rotate_own_prekeys_on_tick(&mut own, &store, late, &mut unsaved);
        assert!(
            prekey_fits_pair(own.current().valid_until, late),
            "a pair builds to the locked node"
        );
        assert!(unsaved, "the epoch is owed to the sidecar");

        store.unlock(dek);
        assert!(settle_own_prekeys(&mut own, &store, late));
        let reread =
            OfflinePrekeyStore::from_bytes(&store.own_prekeys_load().unwrap().unwrap()).unwrap();
        assert_eq!(reread.current(), own.current(), "on disk after unlock");
        drop(store);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&sidecar);
    }

    /// TASK-221: slots loaded from the sidecar and rotated while locked are
    /// settled once each — the loaded ones are not laid over themselves.
    #[test]
    fn settling_an_in_memory_rotation_does_not_double_the_loaded_slots() {
        let db = file_store_path("locked-rotate-dup");
        let sidecar = min_store::own_prekeys::own_prekeys_path_for(&db);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&sidecar);
        let dek = [0x5F; 32];
        let mut store = min_store::Store::open(&db, Some(dek)).unwrap();
        store
            .own_prekeys_save(&OfflinePrekeyStore::new(T0).to_bytes())
            .unwrap();
        let mut own = load_own_prekeys(&store, T0).unwrap();
        store.lock();

        // Due, with the first slot still in its grace.
        let due = T0 + PREKEY_ROTATION_PERIOD_SECS + 1;
        let mut unsaved = false;
        rotate_own_prekeys_on_tick(&mut own, &store, due, &mut unsaved);
        assert_eq!(own.live_epochs(), vec![1, 2]);

        store.unlock(dek);
        assert!(settle_own_prekeys(&mut own, &store, due));
        assert_eq!(own.live_epochs(), vec![1, 2], "each slot once");
        drop(store);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&sidecar);
    }

    // -- PREKEY-ROTATION S3 --------------------------------------------------

    /// The race gap 4 closes: two independent `Store` handles on the same
    /// path (FFI's `intro_card_export` vs. the node loop's boot) both find no
    /// sidecar and both call `load_own_prekeys` — before the fix, the second
    /// writer's `own_prekeys_save` would silently clobber the first writer's
    /// already-handed-out epoch. Simulated by calling `load_own_prekeys`
    /// twice against two separate `Store::open` handles with nothing on disk
    /// yet: the second call must return the FIRST call's epoch, not its own
    /// fresh one, and what is on the sidecar afterwards must match it.
    #[test]
    fn a_second_loader_on_an_empty_sidecar_adopts_the_first_loaders_epoch() {
        let db = file_store_path("race");
        let sidecar = min_store::own_prekeys::own_prekeys_path_for(&db);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&sidecar);

        let first_store = min_store::Store::open(&db, None).unwrap();
        let first = load_own_prekeys(&first_store, T0).unwrap();

        let second_store = min_store::Store::open(&db, None).unwrap();
        let second = load_own_prekeys(&second_store, T0 + 1).unwrap();

        assert_eq!(
            second.current(),
            first.current(),
            "the loser adopts the winner's epoch instead of handing out an unpersisted one"
        );

        let on_disk =
            OfflinePrekeyStore::from_bytes(&first_store.own_prekeys_load().unwrap().unwrap())
                .unwrap();
        assert_eq!(
            on_disk.current(),
            first.current(),
            "exactly one epoch reached the sidecar — the first writer's"
        );

        drop(first_store);
        drop(second_store);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&sidecar);
    }

    // -- ONBOARD-1-NFC ------------------------------------------------------

    impl Peer {
        fn card(&self, name: &str) -> Vec<u8> {
            build_own_intro_card(&self.priv_id, &self.dest, &self.spk, name)
        }
    }

    /// Визитка знакомит с НУЛЯ: пира нет ни в сторе, ни в path-table, а после
    /// приёма он сразу и проверяемый (часть А), и офлайн-адресуемый (часть Б).
    /// По эфиру такого не бывает — там сперва нужен announce с core-ключами.
    #[test]
    fn intro_card_binds_a_stranger_in_one_step() {
        let store = min_store::Store::open_in_memory().unwrap();
        let p = peer();
        assert!(store.known_dest_get(p.dest.hash).unwrap().is_none());

        let bound = bind_verified_intro_card(&p.card("Аня"), &store, 9_000).unwrap();
        assert_eq!(bound.dest_hash, p.dest.hash);
        assert_eq!(bound.display_name, "Аня");

        let row = store.known_dest_get(p.dest.hash).unwrap().unwrap();
        assert!(row.is_pq_bound());
        assert_eq!(row.prekey, Some(stored(&p.spk)));
        assert_eq!(row.last_seen_ms, 9_000);
    }

    /// Уже известный маршрут визитка не затирает — она про маршрут не знает.
    #[test]
    fn intro_card_keeps_known_route() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = peer();
        seed_core_only(&store, &mut table, &p, 3);

        bind_verified_intro_card(&p.card(""), &store, 9_000).unwrap();

        let row = store.known_dest_get(p.dest.hash).unwrap().unwrap();
        assert_eq!(row.next_hop, Some([0x42; ADDRESS_LEN]));
        assert_eq!(row.hops, 3);
    }

    /// Единственное, на чём держится самопроверяемость визитки: подменить
    /// core-ключи, сохранив адрес, нельзя — адрес пересчитывается из них.
    #[test]
    fn intro_card_with_swapped_core_keys_is_rejected() {
        let store = min_store::Store::open_in_memory().unwrap();
        let victim = peer();
        let attacker = peer();

        let mut forged = victim.card("Аня");
        let core_at = 2 + ADDRESS_LEN;
        forged[core_at..core_at + min_identity::CORE_PUBLIC_LEN]
            .copy_from_slice(&attacker.priv_id.public().to_bytes());

        assert!(matches!(
            bind_verified_intro_card(&forged, &store, 9_000),
            Err(IntroCardError::Verify(PqBundleError::AddressMismatch))
        ));
        assert!(store.known_dest_get(victim.dest.hash).unwrap().is_none());
    }

    /// Часть Б от ДРУГОГО пира не проходит: подпись коммитит к адресу.
    #[test]
    fn intro_card_with_foreign_prekey_is_rejected() {
        let store = min_store::Store::open_in_memory().unwrap();
        let victim = peer();
        let attacker = peer();

        let mut forged = victim.card("Аня");
        let b_at = 2 + ADDRESS_LEN + min_identity::CORE_PUBLIC_LEN + PQ_BUNDLE_PART_A_WIRE_LEN;
        forged[b_at..b_at + PQ_BUNDLE_PART_B_WIRE_LEN].copy_from_slice(&attacker.part_b_wire());

        assert!(matches!(
            bind_verified_intro_card(&forged, &store, 9_000),
            Err(IntroCardError::Verify(_))
        ));
        assert!(store.known_dest_get(victim.dest.hash).unwrap().is_none());
    }

    /// Обрыв носителя не должен выглядеть как валидная визитка. Проверяем
    /// КАЖДЫЙ префикс, а не только «на байт короче»: у NFC ровно так и рвётся —
    /// на произвольном чанке.
    #[test]
    fn every_truncation_of_a_card_is_rejected() {
        let store = min_store::Store::open_in_memory().unwrap();
        let p = peer();
        let card = p.card("Аня");

        for cut in 0..card.len() {
            assert!(
                bind_verified_intro_card(&card[..cut], &store, 9_000).is_err(),
                "префикс длины {cut} принят как целая визитка"
            );
        }
        assert!(bind_verified_intro_card(&card, &store, 9_000).is_ok());
    }

    /// Лишний хвост — тоже отказ: длина визитки задана её же полями.
    #[test]
    fn trailing_garbage_is_rejected() {
        let store = min_store::Store::open_in_memory().unwrap();
        let p = peer();
        let mut card = p.card("Аня");
        card.push(0xFF);

        assert!(matches!(
            bind_verified_intro_card(&card, &store, 9_000),
            Err(IntroCardError::Malformed(_))
        ));
    }

    /// Имя режется по границе символа: обрыв внутри UTF-8 сделал бы визитку
    /// неразбираемой на приёме, а не просто уродливой.
    #[test]
    fn long_name_is_cut_on_a_char_boundary() {
        let store = min_store::Store::open_in_memory().unwrap();
        let p = peer();
        // Кириллица = 2 байта на символ ⇒ 40 символов = 80 Б > потолка 64.
        let long: String = "я".repeat(40);

        let card = p.card(&long);
        assert_eq!(card.len(), INTRO_CARD_FIXED_LEN + 64);

        let bound = bind_verified_intro_card(&card, &store, 9_000).unwrap();
        assert_eq!(bound.display_name, "я".repeat(32));
    }

    /// Чужой контейнер не принимается по magic/версии — визитка не должна
    /// молча съедать, например, голую часть А.
    #[test]
    fn foreign_container_is_rejected_by_magic_and_version() {
        let store = min_store::Store::open_in_memory().unwrap();
        let p = peer();

        let mut wrong_magic = p.card("");
        wrong_magic[0] = PQ_BUNDLE_PART_A_PREFIX;
        assert!(matches!(
            bind_verified_intro_card(&wrong_magic, &store, 9_000),
            Err(IntroCardError::Malformed(_))
        ));

        let mut wrong_ver = p.card("");
        wrong_ver[1] = INTRO_CARD_VER + 1;
        assert!(matches!(
            bind_verified_intro_card(&wrong_ver, &store, 9_000),
            Err(IntroCardError::Malformed(_))
        ));
    }

    // -- ONBOARD-1: явная деградация на протухшей визитке --------------------

    /// Момент, после которого пре-ключ визитки `peer()` (эпоха выпущена в
    /// `T0`) уже точно мёртв у пира: `rotate_if_due` стёр бы этот seed. Он же
    /// момент, начиная с которого визитка обязана отвергаться, а не молча
    /// приниматься с ключом, которым уже некому открыть конверт.
    fn dead_since() -> u64 {
        T0 + PREKEY_ROTATION_PERIOD_SECS + min_ratchet::prekey_rotation::PREKEY_GRACE_SECS
    }

    /// Красный до фикса: старая реализация принимала визитку с любым
    /// `valid_until`, потому что до `PREKEY-ROTATION` S2 пре-ключ никогда не
    /// протухал структурно. Явная ошибка вместо тихой записи мёртвого ключа —
    /// и есть деградация «протух ⇒ за свежим в announce» из `ONBOARD-1`.
    #[test]
    fn intro_card_with_expired_prekey_is_rejected_and_writes_nothing() {
        let store = min_store::Store::open_in_memory().unwrap();
        let p = peer();
        let card = p.card("Аня");

        let now_ms = (dead_since() as i64 + 1) * 1000;
        let err = bind_verified_intro_card(&card, &store, now_ms)
            .expect_err("визитка с мёртвым пре-ключом не должна приниматься");
        assert!(
            matches!(err, IntroCardError::Expired { valid_until, .. } if valid_until == p.spk.valid_until),
            "ожидался Expired с валидным полем valid_until, получено: {err}"
        );
        assert!(
            store.known_dest_get(p.dest.hash).unwrap().is_none(),
            "отвергнутая по протуханию визитка не должна попасть в store"
        );
    }

    /// Граница: `now == dead_since` эпоха ещё жива (страж не должен отвергать
    /// живой ключ — регрессия, которую уже один раз откатили для
    /// `ONBOARD-1-NFC`, см. `PREKEY-ROTATION`).
    #[test]
    fn intro_card_with_prekey_still_in_grace_is_accepted() {
        let store = min_store::Store::open_in_memory().unwrap();
        let p = peer();
        let card = p.card("Аня");

        let now_ms = dead_since() as i64 * 1000;
        let bound = bind_verified_intro_card(&card, &store, now_ms)
            .expect("на границе grace-окна пре-ключ ещё живой");
        assert_eq!(bound.dest_hash, p.dest.hash);
        assert!(store.known_dest_get(p.dest.hash).unwrap().is_some());
    }
}
