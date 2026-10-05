// SPDX-License-Identifier: Apache-2.0
//! `PREKEY-ROTATION` S1: собственный офлайн-ключевой материал перестаёт
//! выводиться из identity-seed'а.
//!
//! Design decisions (decided 2026-08-06) this module must conform to:
//!
//! 1. **`T = 7 дней`, grace `G = 14 дней`** ([`PREKEY_ROTATION_PERIOD_SECS`],
//!    [`PREKEY_GRACE_SECS`]).
//! 2. **`N = 0`**: пачка одноразовых ключей не отгружается, но счётчик `N`
//!    заложен в формат сразу ([`OfflinePrekeyStore::opk_count`]) — поднять его
//!    потом должно быть настройкой, а не сменой формата.
//! 3. **Ноде ключи не отдавать** — ни одноразовые, ни средний SPK. Поэтому
//!    здесь нет ни выгрузки, ни сериализации «для чужого»: [`OfflinePrekeyStore::to_bytes`]
//!    несёт ПРИВАТНЫЕ seed'ы и предназначен ровно для локального Tier-1.
//! 4. **Слоты в бэкап не класть** — по той же причине формат локальный и в
//!    backup-конверт (`min-ffi`, `VACUUM INTO` над `messages.db`) не попадает.
//!
//! ## Почему это вообще чинит прямую секретность
//!
//! Сегодняшний офлайн пре-ключ детерминирован из identity-seed'а
//! ([`crate::pqxdh::derive_static_mlkem_from_seed`] над
//! `PrivateIdentity::mlkem_derivation_seed()`). Это записано как свойство
//! («пре-ключ воссоздаётся из recovery-мнемоники»), и следствие у свойства
//! ровно одно: **утечка мнемоники раскрывает все когда-либо записанные
//! офлайн-конверты**. Стереть такой ключ невозможно — seed его вернёт.
//!
//! Слоты этого модуля рождаются из `getrandom`, а не из identity, и умирают
//! вместе со своим seed'ом. После выхода эпохи за grace-окно материал, которым
//! конверт открывался, физически отсутствует.
//!
//! ## Обе половины, а не одна
//!
//! Слот несёт И ML-KEM-1024 ek, И **отдельный** X25519 pub — не долговременный
//! ключ шифрования личности. Иначе после ротации вся прямая секретность
//! опиралась бы исключительно на ML-KEM: X25519-половину выдала бы та же
//! утечка seed'а. AND-композиция в [`crate::pqxdh`] требует ОБЕИХ половин, и
//! ротировать надо тоже обе. Цена — 32 Б на слот (2% от 1568).
//!
//! Адреса это не касается: `identity_hash` коммитит к долговременному X25519
//! личности, а слот — отдельный ключ, к которому адрес не коммитит (как не
//! коммитит и к ML-KEM пре-ключу). Жёсткая рамка «уравнение адреса не трогаем»
//! соблюдена.
//!
//! ## Эпоха 0 — decrypt-only
//!
//! Ключ, выведенный из identity-seed'а, остаётся **открывающим** и перестаёт
//! быть **объявляемым**. Он ничего не стоит (выводится, а не хранится), и его
//! сохранение делает переход бесплатным для почты, уже лежащей на ноде. Тот же
//! паттерн, что «AES-128 — decrypt-only fallback» в `min_crypto::token`.
//!
//! ## Sans-io
//!
//! Ни часов, ни хранилища: `now_unix_secs` подаётся вызывающим, как
//! `freshness` в [`crate::pq_bundle`]. Ротация — чистая функция от времени,
//! поэтому её переход **исполняется в тесте**, а не имитируется сном.

use hkdf::Hkdf;
use sha2::Sha256;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519Pub, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

use min_identity::{PrivateIdentity, ADDRESS_LEN};

use crate::offline_envelope::{open_offline_envelope, open_offline_envelope_with_keys};
use crate::pair_secret::PAIR_CLOCK_SKEW_SECS;
use crate::pqxdh::{derive_static_mlkem_from_seed, OfflineDecapKey, MLKEM1024_EK_LEN};
use crate::RatchetError;

// ─────────────────────────── пороги и сроки ───────────────────────────
//
// Единственный модуль-владелец: `T` и `G` — продуктовое решение автора
// 2026-08-06, и литералами по сайтам они разъедутся молча.

/// `T` — период ротации SPK. Решение автора 2026-08-06: **7 дней**.
/// За неделю почти любой пир хоть раз появляется, поэтому доля «печатаем
/// стухшим» остаётся низкой.
pub const PREKEY_ROTATION_PERIOD_SECS: u64 = 7 * 24 * 60 * 60;

/// `G` — grace-окно: сколько эпоха ещё **открывает** после того, как перестала
/// быть текущей. Решение автора 2026-08-06: **14 дней**. Прямой размен
/// «прямая секретность ↔ не потерять сообщение»: пока окно не закрылось, FS
/// для этих конвертов не наступила, и величину надо называть, а не прятать.
pub const PREKEY_GRACE_SECS: u64 = 14 * 24 * 60 * 60;

/// `N` — сколько одноразовых пре-ключей (OPK) отгружается в пачке.
/// Решение автора 2026-08-06: **0**. Слот стоил бы 1600 Б, пачка `N=8` —
/// 16 200 Б на каждое знакомство, то есть втрое больше того, что сняла
/// `BUNDLE-B-LAZY-PULL`. Счётчик тем не менее живёт в формате
/// ([`OfflinePrekeyStore::opk_count`]), чтобы поднять `N` было настройкой.
pub const PREKEY_OPK_COUNT: u8 = 0;

/// Длина seed'а слота. Слот хранится **seed'ом**, а не парой ключей: 32 Б
/// против 3168 Б у одного только ML-KEM dk, и стирание слота = стирание
/// seed'а, одно движение.
pub const PREKEY_SLOT_SEED_LEN: usize = 32;

/// Номер эпохи SPK. Растёт на 1 за ротацию.
pub type PrekeyEpoch = u32;

/// Эпоха `0` зарезервирована за ключом, выведенным из identity-seed'а.
/// Слоты этого модуля начинаются с [`PREKEY_EPOCH_FIRST`]; пересечься они не
/// могут, и «эпоха 0» в отчёте об открытии читается однозначно: сработал
/// decrypt-only фолбэк, а не живой слот.
pub const PREKEY_EPOCH_LEGACY: PrekeyEpoch = 0;

/// Первая эпоха собственного (не выводимого из identity) материала.
pub const PREKEY_EPOCH_FIRST: PrekeyEpoch = 1;

// HKDF `info` для двух половин слота. Разные домены обязательны: из одного
// seed'а выводятся ДВА независимых примитива, и совпадение доменов сделало бы
// их коррелированными.
const SLOT_MLKEM_INFO: &[u8] = b"min/prekey-slot/mlkem1024/v1";
const SLOT_X25519_INFO: &[u8] = b"min/prekey-slot/x25519/v1";

// ─────────────────────────── формат at-rest ───────────────────────────

/// Версия локального формата хранилища слотов.
pub const PREKEY_STORE_FORMAT_VER: u8 = 1;

/// `epoch(4 BE) ‖ issued_at(8 BE) ‖ seed(32)`.
const SLOT_RECORD_LEN: usize = 4 + 8 + PREKEY_SLOT_SEED_LEN;

/// `ver(1) ‖ opk_count(1) ‖ slot_count(2 BE)`.
const STORE_HEADER_LEN: usize = 1 + 1 + 2;

/// Разбор локального хранилища слотов. Отдельный тип, а не вариант
/// [`RatchetError`]: «битый файл слотов» и «конверт не открылся» — разные
/// события, и в логе они обязаны читаться по-разному.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PrekeyStoreError {
    #[error(
        "хранилище слотов: неподдерживаемая версия {got} (ожидается {PREKEY_STORE_FORMAT_VER})"
    )]
    UnsupportedVersion { got: u8 },
    #[error("хранилище слотов: неверная длина (получено {got}, ожидалось {want})")]
    BadLength { got: usize, want: usize },
    #[error("хранилище слотов: пусто — ни одной эпохи")]
    Empty,
}

// ─────────────────────────── слот ───────────────────────────

/// Один слот: эпоха, момент выпуска и 32-байтный seed, из которого выводятся
/// обе приватные половины.
struct PrekeySlot {
    epoch: PrekeyEpoch,
    issued_at: u64,
    seed: Zeroizing<[u8; PREKEY_SLOT_SEED_LEN]>,
}

impl PrekeySlot {
    fn new_random(epoch: PrekeyEpoch, issued_at: u64) -> Self {
        let mut seed = Zeroizing::new([0u8; PREKEY_SLOT_SEED_LEN]);
        getrandom::fill(seed.as_mut()).expect("getrandom fill слота");
        Self {
            epoch,
            issued_at,
            seed,
        }
    }

    /// Момент, после которого слот перестаёт быть **текущим** (`issued_at + T`).
    /// Это же значение поедет на провод как `valid_until` части Б1, когда та
    /// появится: отправитель обязан считать SPK стухшим ровно отсюда.
    fn retire_at(&self) -> u64 {
        self.issued_at.saturating_add(PREKEY_ROTATION_PERIOD_SECS)
    }

    /// Момент, после которого слот перестаёт **открывать** (`issued_at + T + G`).
    fn accept_until(&self) -> u64 {
        self.retire_at().saturating_add(PREKEY_GRACE_SECS)
    }

    /// Приватные половины. Выводятся из seed'а по требованию — в структуре
    /// живёт только seed.
    fn secrets(&self) -> (OfflineDecapKey, X25519Secret) {
        let (dk, _ek) = derive_static_mlkem_from_seed(&expand32(&self.seed, SLOT_MLKEM_INFO));
        let x_priv = X25519Secret::from(*expand32(&self.seed, SLOT_X25519_INFO));
        (dk, x_priv)
    }

    fn public(&self) -> PrekeyPublic {
        let (_dk, ek) = derive_static_mlkem_from_seed(&expand32(&self.seed, SLOT_MLKEM_INFO));
        let x_priv = X25519Secret::from(*expand32(&self.seed, SLOT_X25519_INFO));
        PrekeyPublic {
            epoch: self.epoch,
            valid_until: self.retire_at(),
            x25519_pub: X25519Pub::from(&x_priv).to_bytes(),
            mlkem_ek: ek,
        }
    }
}

/// HKDF-Expand seed'а в 32 байта под заданным доменом.
fn expand32(seed: &[u8; PREKEY_SLOT_SEED_LEN], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, seed)
        .expand(info, out.as_mut())
        .expect("HKDF-SHA256 expand 32B не падает");
    out
}

/// Публичная половина слота — ровно то, что отправитель кладёт в
/// [`crate::offline_envelope::seal_offline_envelope`], плюс эпоха и срок.
#[derive(Clone, PartialEq, Eq)]
pub struct PrekeyPublic {
    /// Номер эпохи (≥ [`PREKEY_EPOCH_FIRST`]).
    pub epoch: PrekeyEpoch,
    /// `issued_at + T` — момент, с которого отправитель обязан считать ключ
    /// стухшим и перетянуть свежий.
    pub valid_until: u64,
    /// Среднесрочный X25519 pub слота (НЕ ключ шифрования личности).
    pub x25519_pub: [u8; 32],
    /// ML-KEM-1024 encapsulation-key слота.
    pub mlkem_ek: [u8; MLKEM1024_EK_LEN],
}

impl std::fmt::Debug for PrekeyPublic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrekeyPublic")
            .field("epoch", &self.epoch)
            .field("valid_until", &self.valid_until)
            .finish_non_exhaustive()
    }
}

// ─────────────────────────── хранилище ───────────────────────────

/// Что сделала [`OfflinePrekeyStore::rotate_if_due`]. Возвращается объектом, а
/// не `bool`, потому что вызывающему нужны обе половины исхода — и «выпущена
/// эпоха N», и «умерли эпохи [..]», — а тесту они нужны как **справка об
/// исполнении**: переход состоялся, а не «не упало».
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RotationOutcome {
    /// Номер новой эпохи, если срок вышел и она выпущена.
    pub rotated_to: Option<PrekeyEpoch>,
    /// Эпохи, у которых закончилось grace-окно; их seed'ы уже занулены.
    pub pruned: Vec<PrekeyEpoch>,
}

impl RotationOutcome {
    /// Ротация состоялась (в отличие от «вызвали, но срок не вышел»).
    pub fn rotated(&self) -> bool {
        self.rotated_to.is_some()
    }
}

/// Результат открытия офлайн-конверта с ротацией.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedOfflineEnvelope {
    /// Какой эпохой открылось. [`PREKEY_EPOCH_LEGACY`] ⇒ сработал decrypt-only
    /// фолбэк на ключ из identity-seed'а.
    pub epoch: PrekeyEpoch,
    pub dest_hash: [u8; ADDRESS_LEN],
    pub body: Vec<u8>,
    /// Until when the opening slot accepts: a pair transferred under it
    /// expires no later (`plans/pq-pair-envelope.md` §3.2 step 5). `0` for
    /// [`PREKEY_EPOCH_LEGACY`], which carries no pair.
    pub accept_until: u64,
    /// The X25519 public key that opened it: the slot's SPK, the one a
    /// sender records the transfer on (TASK-236), or the identity's for
    /// [`PREKEY_EPOCH_LEGACY`].
    pub x25519_pub: [u8; 32],
}

/// Ключ эпохи 0 — тот, что выводится из identity-seed'а. Decrypt-only: им
/// открывают уже отправленное, но его больше не объявляют.
pub struct LegacyEpochZero<'a> {
    pub me: &'a PrivateIdentity,
    pub mlkem_dk: &'a OfflineDecapKey,
}

/// Собственные офлайн-слоты (Tier-1).
///
/// **Почему Tier-1, а не `messages.db`.** Приватная половина нужна для приёма
/// почты при ЗАЛОЧЕННОМ DEK: входящее расшифровывается в RAM и спулится,
/// потому что писать в Store нельзя. Слот, уехавший в DEK-запечатанное
/// хранилище, ломает доставку в фоне — а она обязана работать
/// (принятая политика: лок DEK не роняет входящие). Поэтому здесь только байты
/// ([`OfflinePrekeyStore::to_bytes`]), а куда их положить, решает вызывающий.
pub struct OfflinePrekeyStore {
    /// Эпохи по возрастанию; последняя — текущая.
    slots: Vec<PrekeySlot>,
    /// `N` из решения 2. Сегодня всегда [`PREKEY_OPK_COUNT`] = 0; лежит в
    /// формате, чтобы поднятие `N` не было сменой формата.
    opk_count: u8,
}

impl OfflinePrekeyStore {
    /// Завести хранилище с первой эпохой. Seed — из `getrandom`, НЕ из
    /// identity: в этом вся задача.
    pub fn new(now_unix_secs: u64) -> Self {
        Self {
            slots: vec![PrekeySlot::new_random(PREKEY_EPOCH_FIRST, now_unix_secs)],
            opk_count: PREKEY_OPK_COUNT,
        }
    }

    /// `N` — сколько одноразовых пре-ключей отгружается. Сегодня 0.
    pub fn opk_count(&self) -> u8 {
        self.opk_count
    }

    /// Текущая эпоха — та, которую объявляют пирам.
    pub fn current(&self) -> PrekeyPublic {
        self.slots
            .last()
            .expect("хранилище не бывает пустым: new() кладёт эпоху, prune щадит текущую")
            .public()
    }

    /// The current epoch's number, without copying its keys.
    pub fn current_epoch(&self) -> PrekeyEpoch {
        self.slots
            .last()
            .expect("хранилище не бывает пустым: new() кладёт эпоху, prune щадит текущую")
            .epoch
    }

    /// Сколько эпох сейчас способны открывать (текущая + те, что в grace).
    pub fn live_epoch_count(&self) -> usize {
        self.slots.len()
    }

    /// Эпохи, которые сейчас открывают, по возрастанию. Счётчик рассмотренного
    /// для отчётов: «ноль открытий» без него значит «не видно», а не «нечем».
    pub fn live_epochs(&self) -> Vec<PrekeyEpoch> {
        self.slots.iter().map(|s| s.epoch).collect()
    }

    /// Срок вышел ⇒ выпустить новую эпоху; у кого закончилось grace-окно ⇒
    /// стереть. Идемпотентна: второй вызов с тем же `now` ротации не делает.
    ///
    /// The current slot issued more than [`PAIR_CLOCK_SKEW_SECS`] ahead of
    /// `now` is due as well (`plans/pq-pair-envelope.md` §3.0, the owner's
    /// clock went back): otherwise its `retire_at` would put the rotation off
    /// by the whole drift, and part B would keep carrying a slot from the
    /// future. The old slot opens until its own `accept_until`, so forward
    /// secrecy is put off by the drift — named, not cured.
    ///
    /// Порядок «сначала выпустить, потом стереть» существенен: prune щадит
    /// текущую эпоху, и при обратном порядке единственная эпоха с давно
    /// истёкшим grace унесла бы хранилище в пустое состояние.
    pub fn rotate_if_due(&mut self, now_unix_secs: u64) -> RotationOutcome {
        let mut outcome = RotationOutcome::default();

        let due = self
            .slots
            .last()
            .map(|s| {
                now_unix_secs >= s.retire_at()
                    || s.issued_at > now_unix_secs.saturating_add(PAIR_CLOCK_SKEW_SECS)
            })
            .unwrap_or(true);
        if due {
            let next = self
                .slots
                .last()
                .map(|s| s.epoch.saturating_add(1))
                .unwrap_or(PREKEY_EPOCH_FIRST);
            self.slots.push(PrekeySlot::new_random(next, now_unix_secs));
            outcome.rotated_to = Some(next);
        }

        // Текущую (последнюю) не трогаем никогда: её grace ещё не начинался.
        let keep_from = self.slots.len().saturating_sub(1);
        let mut kept = Vec::with_capacity(self.slots.len());
        for (idx, slot) in std::mem::take(&mut self.slots).into_iter().enumerate() {
            if idx < keep_from && now_unix_secs >= slot.accept_until() {
                outcome.pruned.push(slot.epoch);
                // seed зануляется Drop'ом `Zeroizing` ровно здесь — это и есть
                // момент, в который прямая секретность наступает.
                drop(slot);
            } else {
                kept.push(slot);
            }
        }
        self.slots = kept;

        outcome
    }

    /// These slots, issued in memory while the store was locked, laid over
    /// `disk`, the slots the store held: `disk`'s first, then these as the
    /// newest, numbered on from `disk`'s current epoch (step 4г, §7.3 "dead
    /// SPK"). Replacing `disk` instead would drop the slots that envelopes
    /// already in flight were sealed to. The renumbered epoch changes part B
    /// but not the key in it. A slot `disk` already holds — these were
    /// loaded from it and rotated while locked (TASK-221) — is laid once.
    pub fn laid_over(self, disk: OfflinePrekeyStore) -> OfflinePrekeyStore {
        let mut slots = disk.slots;
        let mut next = slots
            .last()
            .map_or(PREKEY_EPOCH_FIRST, |s| s.epoch.saturating_add(1));
        let fresh: Vec<PrekeySlot> = self
            .slots
            .into_iter()
            .filter(|slot| !slots.iter().any(|held| *held.seed == *slot.seed))
            .collect();
        for mut slot in fresh {
            slot.epoch = next;
            next = next.saturating_add(1);
            slots.push(slot);
        }
        OfflinePrekeyStore {
            slots,
            opk_count: disk.opk_count,
        }
    }

    /// Trial-open по живым слотам, затем — ключ эпохи 0 (decrypt-only).
    ///
    /// Перебор идёт от новых эпох к старым: свежий конверт открывается первой
    /// же попыткой, а стоимость перебора несёт только запоздавший.
    ///
    /// Ошибка несёт **счётчик рассмотренного** (сколько эпох перебрано): без
    /// него «не открылось» неотличимо от «нечем было пробовать».
    pub fn open_offline_envelope(
        &self,
        legacy: LegacyEpochZero<'_>,
        bytes: &[u8],
    ) -> Result<OpenedOfflineEnvelope, RatchetError> {
        let mut tried = 0usize;
        for slot in self.slots.iter().rev() {
            tried += 1;
            let (dk, x_priv) = slot.secrets();
            if let Ok((dest_hash, body)) = open_offline_envelope_with_keys(&x_priv, &dk, bytes) {
                return Ok(OpenedOfflineEnvelope {
                    epoch: slot.epoch,
                    dest_hash,
                    body,
                    accept_until: slot.accept_until(),
                    x25519_pub: X25519Pub::from(&x_priv).to_bytes(),
                });
            }
        }

        // Эпоха 0: не объявляется, но открывает. Снимает потерю почты,
        // повисшей на ноде до перехода.
        match open_offline_envelope(legacy.me, legacy.mlkem_dk, bytes) {
            Ok((dest_hash, body)) => Ok(OpenedOfflineEnvelope {
                epoch: PREKEY_EPOCH_LEGACY,
                dest_hash,
                body,
                accept_until: 0,
                x25519_pub: legacy.me.public().encryption_pub_bytes(),
            }),
            Err(e) => Err(RatchetError::OfflineEnvelope(format!(
                "не открылся ни одной живой эпохой (перебрано {tried}) ни ключом эпохи 0: {e}"
            ))),
        }
    }

    /// Сериализовать для Tier-1-хранения. **Несёт приватные seed'ы** — писать
    /// только туда, где живут identity-ключи, и никогда не отдавать ни ноде
    /// (решение 3), ни в backup-конверт (решение 4).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(STORE_HEADER_LEN + self.slots.len() * SLOT_RECORD_LEN);
        out.push(PREKEY_STORE_FORMAT_VER);
        out.push(self.opk_count);
        let count = u16::try_from(self.slots.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&count.to_be_bytes());
        for slot in &self.slots {
            out.extend_from_slice(&slot.epoch.to_be_bytes());
            out.extend_from_slice(&slot.issued_at.to_be_bytes());
            out.extend_from_slice(slot.seed.as_ref());
        }
        out
    }

    /// Разобрать обратно. Fail-closed: версия/длина не сошлись ⇒ `Err`, а не
    /// «сколько разобралось».
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PrekeyStoreError> {
        if bytes.len() < STORE_HEADER_LEN {
            return Err(PrekeyStoreError::BadLength {
                got: bytes.len(),
                want: STORE_HEADER_LEN,
            });
        }
        if bytes[0] != PREKEY_STORE_FORMAT_VER {
            return Err(PrekeyStoreError::UnsupportedVersion { got: bytes[0] });
        }
        let opk_count = bytes[1];
        let count = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        if count == 0 {
            return Err(PrekeyStoreError::Empty);
        }
        let want = STORE_HEADER_LEN + count * SLOT_RECORD_LEN;
        if bytes.len() != want {
            return Err(PrekeyStoreError::BadLength {
                got: bytes.len(),
                want,
            });
        }

        let mut slots = Vec::with_capacity(count);
        for i in 0..count {
            let at = STORE_HEADER_LEN + i * SLOT_RECORD_LEN;
            let epoch =
                PrekeyEpoch::from_be_bytes(bytes[at..at + 4].try_into().expect("срез 4 байта"));
            let issued_at =
                u64::from_be_bytes(bytes[at + 4..at + 12].try_into().expect("срез 8 байт"));
            let mut seed = Zeroizing::new([0u8; PREKEY_SLOT_SEED_LEN]);
            seed.copy_from_slice(&bytes[at + 12..at + SLOT_RECORD_LEN]);
            slots.push(PrekeySlot {
                epoch,
                issued_at,
                seed,
            });
        }
        Ok(Self { slots, opk_count })
    }
}
